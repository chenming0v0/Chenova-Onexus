// SPDX-License-Identifier: AGPL-3.0-only
use super::{Page, auth::Principal, cursor, devices, input};
use crate::error::{ApiError, ApiResult};
use serde_json::{Value, json};
use sqlx::{Row, SqliteConnection, sqlite::SqliteRow};

pub async fn visible(db: &mut SqliteConnection, p: &Principal, id: &str) -> ApiResult<SqliteRow> {
    let device = p.device_only()?;
    input::identifier(id, 32)?;
    sqlx::query("SELECT * FROM sessions WHERE session_id=? AND (initiator=? OR target=?)")
        .bind(id)
        .bind(device)
        .bind(device)
        .fetch_optional(db)
        .await?
        .ok_or_else(ApiError::missing)
}
pub fn live(row: &SqliteRow, now: i64) -> ApiResult<()> {
    if row.get::<String, _>("state") == "expired" || row.get::<i64, _>("expires_at") <= now {
        return Err(ApiError::new(410, "SESSION_EXPIRED"));
    }
    Ok(())
}
pub async fn snapshot(db: &mut SqliteConnection, row: &SqliteRow, now: i64) -> ApiResult<Value> {
    let id: String = row.get("session_id");
    let state: String = row.get("state");
    let mut value = json!({"session_id":id,"wire_version":"ornova/0.2","requested_grant":row.get::<String,_>("requested_grant"),"state":state,"revision":row.get::<i64,_>("revision"),"created_at":row.get::<i64,_>("created_at"),"expires_at":row.get::<i64,_>("expires_at")});
    if let Some(challenge) = row.get::<Option<String>, _>("assist_challenge_id") {
        value["assist_challenge_id"] = json!(challenge);
    }
    if let Some(kind) = row.get::<Option<String>, _>("route_kind") {
        value["route_kind"] = json!(kind);
        value["route_relay"] = json!(row.get::<i64, _>("route_relay") != 0);
        if state == "accepted"
            && let Some(offer) = row.get::<Option<String>, _>("route_offer")
        {
            value["route_offer"] = serde_json::from_str(&offer)
                .map_err(|_| ApiError::new(503, "STORE_UNAVAILABLE"))?;
        }
    }
    if row.get::<bool, _>("assisted") {
        value["authorization_method"] = json!("account_device_code");
    }
    for role in ["initiator", "target"] {
        let device: String = row.get(role);
        let public: String = sqlx::query_scalar("SELECT public_key FROM devices WHERE device_id=?")
            .bind(&device)
            .fetch_one(&mut *db)
            .await?;
        value[role] = json!({"device_id":device,"identity_key":devices::identity(&public)?});
    }
    if state == "accepted" && value["route_kind"] == "sponsored" {
        let guest_key = value["target"]["identity_key"]["public_key"]
            .as_str()
            .ok_or_else(ApiError::invalid)?;
        let permit = super::route_permit::issue(db, row, guest_key).await?;
        value["route_permit"] = permit;
    }
    if let Some(key) = row.get::<Option<String>, _>("route_client_key") {
        value["route_client_key"] = json!(key);
    }
    if let Some(reason) = row.get::<Option<String>, _>("close_reason") {
        value["close_reason"] = json!(reason);
    }
    if state == "accepted" && row.get::<i64, _>("expires_at") > now {
        if row
            .get::<Option<i64>, _>("admission_expires_at")
            .is_some_and(|t| t > now)
        {
            value["admission"] = json!({"context_id":row.get::<String,_>("context_id"),"admission_secret":row.get::<String,_>("admission_secret"),"expires_at":row.get::<i64,_>("admission_expires_at")});
        }
        let coordination = row
            .get::<Option<i64>, _>("coordination_expires_at")
            .unwrap_or(row.get("expires_at"));
        value["coordination_expires_at"] = json!(coordination);
        if let Some(maximum) = row.get::<Option<i64>, _>("media_lease_max_expires_at") {
            value["media_lease"] = json!({
                "max_expires_at":maximum,"renew_after_seconds":30,
                "initiator_expires_at":row.get::<i64,_>("initiator_lease_expires_at"),
                "target_expires_at":row.get::<i64,_>("target_lease_expires_at"),
                "initiator_generation":row.get::<i64,_>("initiator_lease_generation"),
                "target_generation":row.get::<i64,_>("target_lease_generation")
            });
        }
        if coordination <= now {
            return Ok(value);
        }
        let sets=sqlx::query("SELECT device_id,generation,candidates_json,transport_identity_json FROM candidates WHERE session_id=? ORDER BY device_id").bind(&id).fetch_all(db).await?;
        let mut values = Vec::new();
        for set in sets {
            let candidates: Vec<Value> =
                serde_json::from_str(&set.get::<String, _>("candidates_json"))
                    .map_err(|_| ApiError::new(503, "STORE_UNAVAILABLE"))?;
            let candidates: Vec<Value> = candidates
                .into_iter()
                .filter(|c| c["expires_at"].as_i64().is_some_and(|t| t > now))
                .collect();
            let identity: Value =
                serde_json::from_str(&set.get::<String, _>("transport_identity_json"))
                    .map_err(|_| ApiError::new(503, "STORE_UNAVAILABLE"))?;
            values.push(json!({"device_id":set.get::<String,_>("device_id"),"candidate_generation":set.get::<i64,_>("generation"),"candidates":candidates,"transport_identity":identity}));
        }
        value["candidate_sets"] = json!(values);
    }
    Ok(value)
}
pub async fn list(
    db: &mut SqliteConnection,
    p: &Principal,
    page: &Page,
    key: &[u8],
    now: i64,
) -> ApiResult<Value> {
    let device = p.device_only()?;
    let c = cursor::decode(key, p, "sessions", page.cursor.as_deref(), now)?;
    let (time, id) = c
        .map(|c| (c.time, c.position))
        .unwrap_or((0, String::new()));
    let rows=sqlx::query("SELECT * FROM sessions WHERE (initiator=? OR target=?) AND (created_at>? OR (created_at=? AND session_id>?)) ORDER BY created_at,session_id LIMIT ?")
        .bind(device).bind(device).bind(time).bind(time).bind(id).bind(page.limit+1).fetch_all(&mut *db).await?;
    let mut items = Vec::new();
    for row in rows.iter().take(page.limit as usize) {
        items.push(snapshot(db, row, now).await?);
    }
    let mut value = json!({"items":items});
    if rows.len() > page.limit as usize {
        let row = &rows[page.limit as usize - 1];
        value["next_cursor"] = json!(cursor::encode(
            key,
            p,
            "sessions",
            row.get("session_id"),
            row.get("created_at"),
            now
        )?);
    }
    Ok(value)
}
