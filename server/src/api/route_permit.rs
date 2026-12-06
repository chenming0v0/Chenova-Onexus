// SPDX-License-Identifier: AGPL-3.0-only
use crate::{
    crypto,
    error::{ApiError, ApiResult},
};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::Sha256;
use sqlx::{Row, SqliteConnection, sqlite::SqliteRow};

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Claims {
    pub session_id: String,
    pub sponsor: String,
    pub guest_key: String,
    pub audience: String,
    pub expires_at: i64,
}
fn message(claims: &Claims) -> ApiResult<Vec<u8>> {
    let mut bytes = b"onexus/route-permit/v1\0".to_vec();
    bytes.extend(serde_json::to_vec(claims).map_err(|_| ApiError::invalid())?);
    Ok(bytes)
}
pub(super) async fn issue(
    db: &mut SqliteConnection,
    row: &SqliteRow,
    guest: &str,
) -> ApiResult<Value> {
    let secret: String = sqlx::query_scalar("SELECT cursor_key FROM instance WHERE singleton=1")
        .fetch_one(db)
        .await?;
    let seed = crypto::decode::<32>(&secret)?;
    let mut derive = Hmac::<Sha256>::new_from_slice(&seed).map_err(|_| ApiError::invalid())?;
    derive.update(b"onexus/route-issuer-key/v1\0");
    let signing = SigningKey::from_bytes(&derive.finalize().into_bytes().into());
    let claims = Claims {
        session_id: row.get("session_id"),
        sponsor: row.get("initiator"),
        guest_key: guest.into(),
        audience: row.get("route_audience"),
        expires_at: row.get("expires_at"),
    };
    let signature = signing.sign(&message(&claims)?);
    Ok(
        json!({"issuer":crypto::b64(signing.verifying_key().as_bytes()),"signature":crypto::b64(&signature.to_bytes()),"claims":claims}),
    )
}
pub(super) async fn verify(
    db: &mut SqliteConnection,
    value: &Value,
    sponsor: &str,
    now: i64,
) -> ApiResult<(Claims, String)> {
    let issuer = super::input::string(value, "issuer")?;
    let key =
        VerifyingKey::from_bytes(&crypto::public_key(issuer)?).map_err(|_| ApiError::invalid())?;
    let claims: Claims =
        serde_json::from_value(value["claims"].clone()).map_err(|_| ApiError::invalid())?;
    let signature =
        Signature::from_bytes(&crypto::decode(super::input::string(value, "signature")?)?);
    key.verify_strict(&message(&claims)?, &signature)
        .map_err(|_| ApiError::forbidden())?;
    let instance: String = sqlx::query_scalar("SELECT instance_id FROM instance WHERE singleton=1")
        .fetch_one(db)
        .await?;
    if claims.audience != instance
        || claims.sponsor != sponsor
        || claims.expires_at <= now
        || claims.expires_at > now + 150
    {
        return Err(ApiError::forbidden());
    }
    super::input::identifier(&claims.session_id, 32)?;
    crypto::public_key(&claims.guest_key)?;
    Ok((claims, issuer.into()))
}
