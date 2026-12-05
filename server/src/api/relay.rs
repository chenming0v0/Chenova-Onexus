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
    let expiry: Option<i64> = sqlx::query_scalar("SELECT min(ta.expires_at,tb.expires_at) FROM devices a JOIN tokens ta ON ta.device_id=a.device_id AND ta.account_id=a.account_id JOIN devices b ON b.device_id=? JOIN tokens tb ON tb.device_id=b.device_id AND tb.account_id=b.account_id JOIN accounts ab ON ab.account_id=b.account_id AND ab.active=1 JOIN accounts aa ON aa.account_id=a.account_id AND aa.active=1 WHERE a.device_id=? AND a.revoked=0 AND b.revoked=0")
        .bind(row.get::<String,_>("target")).bind(row.get::<String,_>("initiator")).fetch_optional(&mut *db).await?;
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
