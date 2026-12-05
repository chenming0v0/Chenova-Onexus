// SPDX-License-Identifier: AGPL-3.0-only
use super::Endpoint;
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use hmac::{Hmac, Mac};
use serde::Deserialize;
use sha2::Sha256;

// 签发端与独立 UDP 监听器共享打洞密钥，签名包含固定上下文与原始载荷。
const CONTEXT: &[u8] = b"onexus/punch/v1\0";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Payload {
    v: u8,
    sid: String,
    dev: String,
    peer: String,
    #[allow(dead_code)]
    probe: String,
    exp: i64,
    eps: Vec<Endpoint>,
}

pub struct Verified {
    pub sid: String,
    #[allow(dead_code)]
    pub dev: String,
    #[allow(dead_code)]
    pub peer: String,
}

// 密钥必须是规范的无填充 base64url，且解码后至少 32 字节，与签发端校验一致。
pub fn secret(text: &str) -> Option<Vec<u8>> {
    let bytes = URL_SAFE_NO_PAD.decode(text).ok()?;
    if bytes.len() < 32 || URL_SAFE_NO_PAD.encode(&bytes) != text {
        return None;
    }
    Some(bytes)
}

pub fn issue_ticket(
    key: &[u8],
    sid: &str,
    device: &str,
    peer: &str,
    probe: &str,
    expires: i64,
    configured: &[Endpoint],
) -> Option<(String, Vec<Endpoint>)> {
    let mut selected = Vec::new();
    let mut ticket = None;
    for endpoint in configured {
        selected.push(endpoint.clone());
        let msg = serde_json::json!({"v":1,"sid":sid,"dev":device,"peer":peer,"probe":probe,"exp":expires,"eps":selected});
        let raw = serde_json::to_vec(&msg).ok()?;
        let mut mac = Hmac::<Sha256>::new_from_slice(key).ok()?;
        mac.update(CONTEXT);
        mac.update(&raw);
        let candidate = format!(
            "p1.{}.{}",
            URL_SAFE_NO_PAD.encode(&raw),
            URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes())
        );
        // STUN 头、USERNAME 的四字节对齐和 FINGERPRINT 均计入单包预算。
        if 32 + candidate.len().next_multiple_of(4) <= 576 {
            ticket = Some(candidate);
        } else {
            selected.pop();
        }
    }
    ticket.map(|value| (value, selected))
}

// 验签只覆盖票据携带的原始 payload 字节，不做 JSON 重排，因此与签发端逐字节一致。
pub fn verify(secret: &[u8], ticket: &str, public: &[Endpoint], now: i64) -> Option<Verified> {
    let mut parts = ticket.split('.');
    if parts.next()? != "p1" {
        return None;
    }
    let payload = URL_SAFE_NO_PAD.decode(parts.next()?).ok()?;
    let mac = URL_SAFE_NO_PAD.decode(parts.next()?).ok()?;
    if parts.next().is_some() {
        return None;
    }
    let mut hmac = Hmac::<Sha256>::new_from_slice(secret).ok()?;
    hmac.update(CONTEXT);
    hmac.update(&payload);
    hmac.verify_slice(&mac).ok()?;
    let payload: Payload = serde_json::from_slice(&payload).ok()?;
    if payload.v != 1
        || payload.exp <= now
        || payload.sid.is_empty()
        || payload.dev.is_empty()
        || payload.peer.is_empty()
    {
        return None;
    }
    // 公开身份由运营方显式配置；DNS、私网监听和端口映射不改变票据目标。
    let matched = payload.eps.iter().any(|endpoint| public.contains(endpoint));
    if !matched {
        return None;
    }
    Some(Verified {
        sid: payload.sid,
        dev: payload.dev,
        peer: payload.peer,
    })
}
