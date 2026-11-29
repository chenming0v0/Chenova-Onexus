// SPDX-License-Identifier: AGPL-3.0-only
use super::{auth::Principal, input, snapshot};
use crate::{
    error::{ApiError, ApiResult},
    relay::Runtime,
};
use serde_json::{Value, json};
use sqlx::{Row, SqliteConnection};
use std::sync::Arc;

pub async fn credentials(
    db: &mut SqliteConnection,
    runtime: Option<&Arc<Runtime>>,
    p: &Principal,
    id: &str,
    body: &Value,
    now: i64,
) -> ApiResult<Value> {
    let device = p.device_only()?;
    input::fields(body, &["expected_grant"], &[])?;
    input::choice(body, "expected_grant", &["media_session"])?;
    let row = snapshot::visible(db, p, id).await?;
    snapshot::live(&row, now)?;
    if row.get::<String, _>("state") != "accepted"
        || row.get::<String, _>("requested_grant") != "media_session"
        || row
            .get::<Option<i64>, _>("media_lease_max_expires_at")
            .is_none()
    {
        return Err(ApiError::conflict());
    }
    let runtime = runtime.ok_or_else(|| ApiError::new(422, "RELAY_UNAVAILABLE"))?;
    let expiry: Option<i64> = sqlx::query_scalar("SELECT min(ta.expires_at,tb.expires_at) FROM tokens ta JOIN tokens tb ON tb.account_id=ta.account_id WHERE ta.device_id=? AND tb.device_id=? AND ta.account_id=?")
        .bind(row.get::<String,_>("initiator")).bind(row.get::<String,_>("target"))
        .bind(&p.account).fetch_optional(&mut *db).await?;
    let expiry = expiry
        .filter(|t| *t > now)
        .ok_or_else(ApiError::conflict)?
        .min(row.get("expires_at"));
    runtime.issue(id, &p.account, device, &p.token_hash, expiry, now)
}
pub async fn revoke(
    db: &mut SqliteConnection,
    runtime: Option<&Arc<Runtime>>,
    p: &Principal,
    id: &str,
) -> ApiResult<Value> {
    let row = snapshot::visible(db, p, id).await?;
    if row.get::<String, _>("requested_grant") != "media_session" {
        return Err(ApiError::conflict());
    }
    let runtime = runtime.ok_or_else(|| ApiError::new(422, "RELAY_UNAVAILABLE"))?;
    runtime.revoke(id, p.device_only()?).await;
    Ok(json!({"revoked":true}))
}
