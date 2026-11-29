// SPDX-License-Identifier: AGPL-3.0-or-later
//! 信令与账号处理的纯逻辑，HTTP 层只负责序列化与鉴权提取。

use crate::error::ApiError;
use crate::store::{AccountRecord, CandidateRecord, DeviceRecord, MemStore, SessionRecord};
use crate::ticket::{issue_session_token, issue_ticket, now};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;

const ONLINE_WINDOW: i64 = 90;
const CANDIDATE_WINDOW: i64 = 120;
const SESSION_TTL: i64 = 60;
const PBKDF2_ITERATIONS: u32 = 100_000;

#[derive(Debug, Deserialize)]
pub struct RegisterRequest {
    pub device_id: String,
    pub ed25519_pub: String,
    pub name: Option<String>,
    pub udp_port: u16,
}

#[derive(Debug, Serialize)]
pub struct RegisterResponse {
    pub ticket: String,
    pub expires_in: i64,
    pub observed_addr: String,
    pub server_time: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Candidate {
    #[serde(rename = "type")]
    pub kind: String,
    pub ip: String,
    pub port: u16,
}

#[derive(Debug, Deserialize)]
pub struct AddressRequest {
    pub target_device_id: String,
}

#[derive(Debug, Serialize)]
pub struct AddressResponse {
    pub target: PeerInfo,
}

#[derive(Debug, Serialize)]
pub struct PeerInfo {
    pub device_id: String,
    pub ed25519_pub: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    pub online: bool,
    pub candidates: Vec<Candidate>,
}

#[derive(Debug, Deserialize)]
pub struct CandidatesRequest {
    pub candidates: Vec<Candidate>,
}

#[derive(Debug, Serialize)]
pub struct CandidatesResponse {
    pub peer_candidates: Vec<Candidate>,
}

#[derive(Debug, Deserialize)]
pub struct SessionRequest {
    pub target_device_id: String,
    pub local_candidates: Vec<Candidate>,
}

#[derive(Debug, Serialize)]
pub struct SessionResponse {
    pub session_id: String,
    pub expires_in: i64,
}

fn is_hex_device_id(value: &str) -> bool {
    value.len() == 32
        && value
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

fn decode_base64_32(value: &str) -> Option<Vec<u8>> {
    use base64::{engine::general_purpose::STANDARD, Engine as _};
    let bytes = STANDARD.decode(value).ok()?;
    (bytes.len() == 32).then_some(bytes)
}

pub fn verify_device_id(device_id: &str, ed25519_pub: &str) -> bool {
    let Some(pub_bytes) = decode_base64_32(ed25519_pub) else {
        return false;
    };
    let digest = Sha256::digest(pub_bytes);
    hex::encode(&digest[..16]) == device_id
}

pub fn register(
    store: &mut MemStore,
    secret: &str,
    request: RegisterRequest,
    observed_ip: String,
) -> Result<RegisterResponse, ApiError> {
    if !is_hex_device_id(&request.device_id) {
        return Err(ApiError::invalid("device_id 必须是 32 位小写 hex"));
    }
    if !verify_device_id(&request.device_id, &request.ed25519_pub) {
        return Err(ApiError::invalid("ed25519_pub 与 device_id 不匹配"));
    }
    if request.udp_port == 0 {
        return Err(ApiError::invalid("udp_port 非法"));
    }
    if store.blacklist.contains(&request.device_id) {
        return Err(ApiError::forbidden("设备已被封禁"));
    }
    let ts = now();
    let record = DeviceRecord {
        device_id: request.device_id.clone(),
        ed25519_pub: request.ed25519_pub,
        name: request.name,
        udp_port: request.udp_port,
        observed_ip: observed_ip.clone(),
        last_seen_at: ts,
        created_at: store
            .devices
            .get(&request.device_id)
            .map(|existing| existing.created_at)
            .unwrap_or(ts),
    };
    store.devices.insert(request.device_id.clone(), record);
    Ok(RegisterResponse {
        ticket: issue_ticket(secret, &request.device_id),
        expires_in: 300,
        observed_addr: observed_ip,
        server_time: chrono_like_now(),
    })
}

pub fn address(
    store: &mut MemStore,
    requester: &str,
    request: AddressRequest,
) -> Result<AddressResponse, ApiError> {
    if !is_hex_device_id(&request.target_device_id) {
        return Err(ApiError::invalid("target_device_id 非法"));
    }
    let ts = now();
    if let Some(me) = store.devices.get_mut(requester) {
        me.last_seen_at = ts;
    }
    if let Some(peer) = store.devices.get(&request.target_device_id) {
        let candidates = store
            .candidates
            .get(&request.target_device_id)
            .map(|list| {
                list.iter()
                    .filter(|item| ts - item.submitted_at <= CANDIDATE_WINDOW)
                    .rev()
                    .take(16)
                    .map(|item| Candidate {
                        kind: item.kind.clone(),
                        ip: item.ip.clone(),
                        port: item.port,
                    })
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();
        let online = ts - peer.last_seen_at < ONLINE_WINDOW;
        return Ok(AddressResponse {
            target: PeerInfo {
                device_id: peer.device_id.clone(),
                ed25519_pub: peer.ed25519_pub.clone(),
                name: peer.name.clone(),
                online,
                candidates,
            },
        });
    }
    Ok(AddressResponse {
        target: PeerInfo {
            device_id: request.target_device_id,
            ed25519_pub: String::new(),
            name: None,
            online: false,
            candidates: Vec::new(),
        },
    })
}

pub fn submit_candidates(
    store: &mut MemStore,
    device_id: &str,
    request: CandidatesRequest,
) -> Result<CandidatesResponse, ApiError> {
    if request.candidates.len() > 16 {
        return Err(ApiError::invalid("候选过多"));
    }
    let ts = now();
    for candidate in &request.candidates {
        validate_candidate(candidate)?;
        store
            .candidates
            .entry(device_id.to_string())
            .or_default()
            .push(CandidateRecord {
                kind: candidate.kind.clone(),
                ip: candidate.ip.clone(),
                port: candidate.port,
                submitted_at: ts,
            });
    }
    if let Some(me) = store.devices.get_mut(device_id) {
        me.last_seen_at = ts;
    }
    store.purge_expired(ts);
    let peer_id = store
        .sessions
        .values()
        .filter(|session| session.expires_at > ts)
        .find(|session| session.host_id == device_id || session.client_id == device_id)
        .map(|session| {
            if session.host_id == device_id {
                session.client_id.clone()
            } else {
                session.host_id.clone()
            }
        });
    let peer_candidates = peer_id
        .and_then(|peer| {
            store.candidates.get(&peer).map(|list| {
                list.iter()
                    .filter(|item| ts - item.submitted_at <= CANDIDATE_WINDOW)
                    .rev()
                    .take(16)
                    .map(|item| Candidate {
                        kind: item.kind.clone(),
                        ip: item.ip.clone(),
                        port: item.port,
                    })
                    .collect::<Vec<_>>()
            })
        })
        .unwrap_or_default();
    Ok(CandidatesResponse { peer_candidates })
}

pub fn create_session(
    store: &mut MemStore,
    device_id: &str,
    request: SessionRequest,
) -> Result<SessionResponse, ApiError> {
    if !is_hex_device_id(&request.target_device_id) {
        return Err(ApiError::invalid("target_device_id 非法"));
    }
    if !store.devices.contains_key(&request.target_device_id) {
        return Err(ApiError::not_found("目标设备未注册"));
    }
    let ts = now();
    let session_id = Uuid::new_v4().to_string();
    store.sessions.insert(
        session_id.clone(),
        SessionRecord {
            session_id: session_id.clone(),
            host_id: device_id.to_string(),
            client_id: request.target_device_id.clone(),
            created_at: ts,
            expires_at: ts + SESSION_TTL,
        },
    );
    for candidate in &request.local_candidates {
        validate_candidate(candidate)?;
        store
            .candidates
            .entry(device_id.to_string())
            .or_default()
            .push(CandidateRecord {
                kind: candidate.kind.clone(),
                ip: candidate.ip.clone(),
                port: candidate.port,
                submitted_at: ts,
            });
    }
    store.purge_expired(ts);
    Ok(SessionResponse {
        session_id,
        expires_in: SESSION_TTL,
    })
}

fn validate_candidate(candidate: &Candidate) -> Result<(), ApiError> {
    if candidate.kind != "srflx" && candidate.kind != "local" {
        return Err(ApiError::invalid("候选类型非法"));
    }
    if candidate.ip.is_empty() || candidate.ip.len() > 64 || candidate.port == 0 {
        return Err(ApiError::invalid("候选地址非法"));
    }
    Ok(())
}

#[derive(Debug, Deserialize)]
pub struct AccountRegisterRequest {
    pub username: String,
    pub password: String,
}

#[derive(Debug, Serialize)]
pub struct AccountRegisterResponse {
    pub account_id: String,
}

#[derive(Debug, Deserialize)]
pub struct AccountLoginRequest {
    pub username: String,
    pub password: String,
}

#[derive(Debug, Serialize)]
pub struct AccountLoginResponse {
    pub account_id: String,
    pub session_token: String,
    pub expires_in: i64,
}

#[derive(Debug, Deserialize)]
pub struct BindDeviceRequest {
    pub device_id: String,
}

pub fn account_register(
    store: &mut MemStore,
    request: AccountRegisterRequest,
) -> Result<AccountRegisterResponse, ApiError> {
    if !(3..=32).contains(&request.username.len())
        || !request
            .username
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return Err(ApiError::invalid("用户名需为 3-32 位字母数字下划线"));
    }
    if !(8..=128).contains(&request.password.len()) {
        return Err(ApiError::invalid("密码长度需为 8-128"));
    }
    if store.username_index.contains_key(&request.username) {
        return Err(ApiError::conflict("USERNAME_TAKEN", "用户名已存在"));
    }
    let account_id = Uuid::new_v4().to_string();
    let salt = Uuid::new_v4().as_bytes().to_vec();
    let pw_hash = hash_password(&request.password, &salt);
    store.accounts.insert(
        account_id.clone(),
        AccountRecord {
            account_id: account_id.clone(),
            username: request.username.clone(),
            pw_hash,
            created_at: now(),
        },
    );
    store
        .username_index
        .insert(request.username, account_id.clone());
    Ok(AccountRegisterResponse { account_id })
}

pub fn account_login(
    store: &MemStore,
    secret: &str,
    request: AccountLoginRequest,
) -> Result<AccountLoginResponse, ApiError> {
    let account_id = store
        .username_index
        .get(&request.username)
        .ok_or_else(|| ApiError::unauthorized("用户名或密码错误"))?;
    let account = store
        .accounts
        .get(account_id)
        .ok_or_else(|| ApiError::unauthorized("用户名或密码错误"))?;
    if !verify_password(&request.password, &account.pw_hash) {
        return Err(ApiError::unauthorized("用户名或密码错误"));
    }
    Ok(AccountLoginResponse {
        account_id: account.account_id.clone(),
        session_token: issue_session_token(secret, &account.account_id),
        expires_in: 604_800,
    })
}

pub fn bind_device(
    store: &mut MemStore,
    account_id: &str,
    request: BindDeviceRequest,
) -> Result<(), ApiError> {
    if !is_hex_device_id(&request.device_id) {
        return Err(ApiError::invalid("device_id 非法"));
    }
    if let Some(bound_account) = store.account_devices.get(&request.device_id) {
        if bound_account != account_id {
            return Err(ApiError::conflict(
                "DEVICE_ALREADY_BOUND",
                "设备已绑定其他账号",
            ));
        }
    }
    store
        .account_devices
        .insert(request.device_id, account_id.to_string());
    Ok(())
}

fn hash_password(password: &str, salt: &[u8]) -> String {
    let mut output = [0u8; 32];
    pbkdf2::pbkdf2_hmac::<Sha256>(password.as_bytes(), salt, PBKDF2_ITERATIONS, &mut output);
    use base64::{engine::general_purpose::STANDARD, Engine as _};
    format!(
        "pbkdf2${PBKDF2_ITERATIONS}${}${}",
        STANDARD.encode(salt),
        STANDARD.encode(output)
    )
}

fn verify_password(password: &str, stored: &str) -> bool {
    use base64::{engine::general_purpose::STANDARD, Engine as _};
    let parts: Vec<&str> = stored.split('$').collect();
    if parts.len() != 4 || parts[0] != "pbkdf2" {
        return false;
    }
    let Ok(iterations) = parts[1].parse::<u32>() else {
        return false;
    };
    let Ok(salt) = STANDARD.decode(parts[2]) else {
        return false;
    };
    let Ok(expected) = STANDARD.decode(parts[3]) else {
        return false;
    };
    let mut output = [0u8; 32];
    pbkdf2::pbkdf2_hmac::<Sha256>(password.as_bytes(), &salt, iterations, &mut output);
    output
        .iter()
        .zip(expected.iter())
        .fold(0u8, |acc, (a, b)| acc | (a ^ b))
        == 0
        && output.len() == expected.len()
}

fn chrono_like_now() -> String {
    let seconds = now();
    let days = seconds.div_euclid(86_400);
    let secs_of_day = seconds.rem_euclid(86_400);
    let (year, month, day) = civil_from_days(days);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        secs_of_day / 3600,
        (secs_of_day % 3600) / 60,
        secs_of_day % 60
    )
}

fn civil_from_days(days_since_epoch: i64) -> (i64, i64, i64) {
    let z = days_since_epoch + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (if m <= 2 { y + 1 } else { y }, m, d)
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::engine::general_purpose::STANDARD;
    use base64::Engine as _;

    fn make_pub(pub_key: &[u8; 32]) -> (String, String) {
        let digest = Sha256::digest(pub_key);
        (hex::encode(&digest[..16]), STANDARD.encode(pub_key))
    }

    #[test]
    fn 注册校验设备指纹() {
        let mut store = MemStore::default();
        let key = [3u8; 32];
        let (device_id, pub_base64) = make_pub(&key);
        let response = register(
            &mut store,
            "secret",
            RegisterRequest {
                device_id: device_id.clone(),
                ed25519_pub: pub_base64,
                name: Some("测试机".into()),
                udp_port: 47832,
            },
            "127.0.0.1".into(),
        )
        .expect("注册应成功");
        assert_eq!(response.expires_in, 300);
        assert!(store.devices.contains_key(&device_id));
    }

    #[test]
    fn 错误公钥被拒绝() {
        let mut store = MemStore::default();
        let result = register(
            &mut store,
            "secret",
            RegisterRequest {
                device_id: "0".repeat(32),
                ed25519_pub: STANDARD.encode([9u8; 32]),
                name: None,
                udp_port: 1000,
            },
            "127.0.0.1".into(),
        );
        assert!(result.is_err());
    }

    #[test]
    fn 账号注册登录与绑定() {
        let mut store = MemStore::default();
        let created = account_register(
            &mut store,
            AccountRegisterRequest {
                username: "tester".into(),
                password: "password123".into(),
            },
        )
        .expect("注册账号");
        let login = account_login(
            &store,
            "secret",
            AccountLoginRequest {
                username: "tester".into(),
                password: "password123".into(),
            },
        )
        .expect("登录");
        assert_eq!(login.account_id, created.account_id);
        bind_device(
            &mut store,
            &created.account_id,
            BindDeviceRequest {
                device_id: "a".repeat(32),
            },
        )
        .expect("绑定设备");
    }
}
