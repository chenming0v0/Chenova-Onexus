// SPDX-License-Identifier: AGPL-3.0-or-later
//! HMAC-SHA256 自包含票据，语义与 cf-edge 一致。

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use hmac::{Hmac, KeyInit, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;

type HmacSha256 = Hmac<Sha256>;

#[derive(Debug, Serialize, Deserialize)]
pub struct TicketPayload {
    #[serde(alias = "aid")]
    pub subject: String,
    pub exp: i64,
}

fn sign(secret: &str, data: &str) -> Vec<u8> {
    let mut mac = HmacSha256::new_from_slice(secret.as_bytes()).expect("HMAC 接受任意长度密钥");
    mac.update(data.as_bytes());
    mac.finalize().into_bytes().to_vec()
}

fn make_token(secret: &str, subject: &str, ttl_seconds: i64, prefix: &str) -> String {
    let payload = TicketPayload {
        subject: subject.to_string(),
        exp: now() + ttl_seconds,
    };
    let payload_part = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&payload).unwrap_or_default());
    let signature = sign(secret, &format!("{prefix}{payload_part}"));
    format!("{payload_part}.{}", URL_SAFE_NO_PAD.encode(signature))
}

fn parse_token(secret: &str, token: &str, prefix: &str) -> Option<TicketPayload> {
    let (payload_part, signature_part) = token.split_once('.')?;
    let expected = sign(secret, &format!("{prefix}{payload_part}"));
    let actual = URL_SAFE_NO_PAD.decode(signature_part).ok()?;
    if expected.len() != actual.len() {
        return None;
    }
    let diff: u8 = expected
        .iter()
        .zip(actual.iter())
        .fold(0, |acc, (a, b)| acc | (a ^ b));
    if diff != 0 {
        return None;
    }
    let payload: TicketPayload =
        serde_json::from_slice(&URL_SAFE_NO_PAD.decode(payload_part).ok()?).ok()?;
    if payload.exp < now() {
        return None;
    }
    Some(payload)
}

pub fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

pub fn issue_ticket(secret: &str, device_id: &str) -> String {
    make_token(secret, device_id, 300, "")
}

pub fn verify_ticket(secret: &str, token: &str) -> Option<String> {
    parse_token(secret, token, "").map(|payload| payload.subject)
}

pub fn issue_session_token(secret: &str, account_id: &str) -> String {
    make_token(secret, account_id, 604_800, "session:")
}

pub fn verify_session_token(secret: &str, token: &str) -> Option<String> {
    parse_token(secret, token, "session:").map(|payload| payload.subject)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn 票据签发与校验() {
        let ticket = issue_ticket("secret", "0123456789abcdef0123456789abcdef");
        assert_eq!(
            verify_ticket("secret", &ticket).as_deref(),
            Some("0123456789abcdef0123456789abcdef")
        );
        assert!(verify_ticket("other", &ticket).is_none());
    }

    #[test]
    fn 账号令牌与设备票据互不通用() {
        let token = issue_session_token("secret", "account-1");
        assert!(verify_ticket("secret", &token).is_none());
        assert_eq!(
            verify_session_token("secret", &token).as_deref(),
            Some("account-1")
        );
    }
}
