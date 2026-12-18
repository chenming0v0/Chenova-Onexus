// SPDX-License-Identifier: AGPL-3.0-only
use super::{auth::Principal, input, snapshot};
use crate::{
    config, crypto,
    error::{ApiError, ApiResult},
    store,
};
use serde_json::{Value, json};
use sqlx::{Row, SqliteConnection};

pub async fn publish(
    db: &mut SqliteConnection,
    p: &Principal,
    id: &str,
    body: &Value,
    now: i64,
) -> ApiResult<Value> {
    let device = p.device_only()?;
    let row = snapshot::visible(db, p, id).await?;
    snapshot::live(&row, now)?;
    if row.get::<String, _>("state") != "accepted"
        || row
            .get::<Option<i64>, _>("admission_expires_at")
            .unwrap_or(0)
            <= now
        || row
            .get::<Option<String>, _>("assist_challenge_id")
            .is_none()
    {
        return Err(ApiError::conflict());
    }
    let kind = row
        .get::<Option<String>, _>("route_kind")
        .ok_or_else(ApiError::conflict)?;
    if kind == "sponsored" {
        if row.get::<String, _>("initiator") != device {
            return Err(ApiError::forbidden());
        }
        input::fields(
            body,
            &["origin", "route_id"],
            &["fingerprint", "certificate_pem"],
        )?;
        let origin = input::string(body, "origin")?;
        if config::origin(origin).ok().as_deref() != Some(origin) {
            return Err(ApiError::invalid());
        }
        input::identifier(input::string(body, "route_id")?, 32)?;
        if let Some(pin) = body.get("fingerprint").and_then(Value::as_str) {
            input::identifier(pin, 64)?;
        }
        if body
            .get("certificate_pem")
            .and_then(Value::as_str)
            .is_some_and(|s| s.len() > 8192)
        {
            return Err(ApiError::invalid());
        }
    } else {
        // 临时 TS 地址仅由受助设备的监听端发布，连接方身份在会话中单独固定。
        if row.get::<String, _>("target") != device {
            return Err(ApiError::forbidden());
        }
        input::fields(body, &["address"], &[])?;
        let addr = input::string(body, "address")?;
        if !(16..=2048).contains(&addr.len())
            || !addr.starts_with("tc")
            || !addr
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || c == b'_' || c == b'-')
        {
            return Err(ApiError::invalid());
        }
    }
    if let Some(old) = row.get::<Option<String>, _>("route_offer") {
        if old != body.to_string() {
            return Err(ApiError::conflict());
        }
    } else {
        sqlx::query("UPDATE sessions SET route_offer=?,revision=revision+1 WHERE session_id=?")
            .bind(body.to_string())
            .bind(id)
            .execute(&mut *db)
            .await?;
        let peer = if row.get::<String, _>("initiator") == device {
            row.get::<String, _>("target")
        } else {
            row.get::<String, _>("initiator")
        };
        store::event(
            db,
            &peer,
            id,
            row.get::<i64, _>("revision") + 1,
            "candidates_updated",
            now,
        )
        .await?;
    }
    Ok(json!({"published":true}))
}

pub async fn fallback(
    db: &mut SqliteConnection,
    p: &Principal,
    id: &str,
    body: &Value,
    now: i64,
) -> ApiResult<Value> {
    input::fields(body, &[], &[])?;
    let row = snapshot::visible(db, p, id).await?;
    snapshot::live(&row, now)?;
    if row.get::<String, _>("state") != "accepted"
        || row
            .get::<Option<i64>, _>("admission_expires_at")
            .unwrap_or(0)
            <= now
        || row.get::<Option<String>, _>("route_kind").as_deref() != Some("sponsored")
        || row.get::<Option<String>, _>("route_offer").is_none()
    {
        return Err(ApiError::conflict());
    }
    if row.get::<i64, _>("route_relay") == 0 {
        // 两端竞争回退时只轮换一次握手上下文，原先的直连准入不能重用。
        sqlx::query("UPDATE sessions SET route_relay=1,context_id=?,admission_secret=?,revision=revision+1 WHERE session_id=?").bind(crypto::id()?).bind(crypto::token("")?).bind(id).execute(&mut *db).await?;
        for role in ["initiator", "target"] {
            store::event(
                db,
                &row.get::<String, _>(role),
                id,
                row.get::<i64, _>("revision") + 1,
                "candidates_updated",
                now,
            )
            .await?;
        }
    }
    let current = snapshot::visible(db, p, id).await?;
    snapshot::snapshot(db, &current, now).await
}
