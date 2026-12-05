// SPDX-License-Identifier: AGPL-3.0-only
use super::{auth::Principal, input, snapshot};
use crate::{
    config::Config,
    crypto,
    error::{ApiError, ApiResult},
    punch,
};
use serde_json::{Value, json};
use sqlx::{Row, SqliteConnection};

pub async fn issue(
    db: &mut SqliteConnection,
    config: &Config,
    p: &Principal,
    id: &str,
    body: &Value,
    now: i64,
) -> ApiResult<Value> {
    let device = p.device_only()?;
    input::fields(body, &["probe_public_key"], &[])?;
    let probe = input::string(body, "probe_public_key")?;
    crypto::decode::<32>(probe)?;
    let row = snapshot::visible(db, p, id).await?;
    snapshot::live(&row, now)?;
    if row.get::<String, _>("state") != "accepted" {
        return Err(ApiError::conflict());
    }
    let admission = row
        .get::<Option<i64>, _>("admission_expires_at")
        .filter(|t| *t > now)
        .ok_or_else(|| ApiError::new(410, "SESSION_EXPIRED"))?;
    let expires = (now - now % 30 + 30)
        .min(admission)
        .min(row.get("expires_at"));
    let initiator: String = row.get("initiator");
    let peer = if device == initiator {
        row.get("target")
    } else {
        initiator
    };
    let key = config
        .punch_ticket_secret
        .as_deref()
        .and_then(punch::secret)
        .ok_or_else(|| ApiError::new(503, "PUNCH_UNAVAILABLE"))?;
    let (ticket, endpoints) = punch::issue_ticket(
        &key,
        id,
        device,
        &peer,
        probe,
        expires,
        &config.punch_public_endpoints,
    )
    .ok_or_else(|| ApiError::new(503, "PUNCH_UNAVAILABLE"))?;
    Ok(
        json!({"session_id":id,"device_id":device,"ticket":ticket,"expires_at":expires,"udp_endpoints":endpoints,"relay_allowed":false}),
    )
}
