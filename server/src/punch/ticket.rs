// SPDX-License-Identifier: AGPL-3.0-only
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use hmac::{Hmac, Mac};
use serde::Deserialize;
use sha2::Sha256;
use std::net::SocketAddr;

// 与 cf-edge 的 PUNCH_TICKET_SECRET 共用；签名输入是固定的上下文加原始 payload 字节。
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

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Endpoint {
    host: String,
    port: u16,
    transport: String,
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

// 验签只覆盖票据携带的原始 payload 字节，不做 JSON 重排，因此与签发端逐字节一致。
pub fn verify(secret: &[u8], ticket: &str, local: SocketAddr, now: i64) -> Option<Verified> {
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
    // 绑定通配地址时无法把本机私有地址与公网 host 比较，只按端口识别；具体地址则精确匹配。
    let matched = payload.eps.iter().any(|endpoint| {
        endpoint.transport == "udp"
            && endpoint.port == local.port()
            && (local.ip().is_unspecified() || endpoint.host == local.ip().to_string())
    });
    if !matched {
        return None;
    }
    Some(Verified {
        sid: payload.sid,
        dev: payload.dev,
        peer: payload.peer,
    })
}
