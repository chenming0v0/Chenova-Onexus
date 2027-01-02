// SPDX-License-Identifier: AGPL-3.0-only
use super::auth::Principal;
use crate::{
    crypto,
    error::{ApiError, ApiResult},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;

#[derive(Serialize, Deserialize)]
pub struct Cursor {
    pub subject: String,
    pub resource: String,
    pub position: String,
    pub time: i64,
    pub expires: i64,
}
pub fn subject(p: &Principal) -> String {
    format!("{}:{}", p.account, p.device.as_deref().unwrap_or("account"))
}
pub fn encode(
    key: &[u8],
    p: &Principal,
    resource: &str,
    position: String,
    time: i64,
    now: i64,
) -> ApiResult<String> {
    let value = Cursor {
        subject: subject(p),
        resource: resource.to_owned(),
        position,
        time,
        expires: now + 300,
    };
    let bytes = serde_json::to_vec(&value).map_err(|_| ApiError::invalid())?;
    let mut mac = Hmac::<Sha256>::new_from_slice(key).map_err(|_| ApiError::invalid())?;
    mac.update(&bytes);
    Ok(crypto::b64(
        &[mac.finalize().into_bytes().as_slice(), &bytes].concat(),
    ))
}
pub fn decode(
    key: &[u8],
    p: &Principal,
    resource: &str,
    raw: Option<&str>,
    now: i64,
) -> ApiResult<Option<Cursor>> {
    let Some(raw) = raw else { return Ok(None) };
    if raw.is_empty()
        || raw.len() > 512
        || !raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return Err(ApiError::invalid());
    }
    let gone = || ApiError::new(410, "CURSOR_EXPIRED");
    let bytes = URL_SAFE_NO_PAD.decode(raw).map_err(|_| gone())?;
    if bytes.len() <= 32 {
        return Err(gone());
    }
    let mut mac = Hmac::<Sha256>::new_from_slice(key).map_err(|_| gone())?;
    mac.update(&bytes[32..]);
    mac.verify_slice(&bytes[..32]).map_err(|_| gone())?;
    let value: Cursor = serde_json::from_slice(&bytes[32..]).map_err(|_| gone())?;
    if value.subject != subject(p) || value.resource != resource || value.expires <= now {
        return Err(gone());
    }
    Ok(Some(value))
}
