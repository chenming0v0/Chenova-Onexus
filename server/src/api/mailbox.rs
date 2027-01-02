// SPDX-License-Identifier: AGPL-3.0-only
use super::{Page, auth::Principal, cursor};
use crate::error::{ApiError, ApiResult};
use serde_json::{Value, json};
use sqlx::{Row, SqliteConnection};

pub async fn poll(
    db: &mut SqliteConnection,
    p: &Principal,
    page: &Page,
    key: &[u8],
    now: i64,
) -> ApiResult<Value> {
    let device = p.device_only()?;
    let row = sqlx::query("SELECT polling_until,mailbox_floor FROM devices WHERE device_id=?")
        .bind(device)
        .fetch_one(&mut *db)
        .await?;
    let polling: i64 = row.get("polling_until");
    if polling <= now {
        return Err(ApiError::new(410, "POLL_WINDOW_CLOSED"));
    }
    let floor: i64 = row.get("mailbox_floor");
    let c = cursor::decode(key, p, "mailbox", page.cursor.as_deref(), now)?;
    let position = match c {
        Some(c) => c
            .position
            .parse::<i64>()
            .map_err(|_| ApiError::new(410, "CURSOR_EXPIRED"))?,
        None => floor,
    };
    if position < floor {
        return Err(ApiError::new(410, "CURSOR_EXPIRED"));
    }
    let rows=sqlx::query("SELECT * FROM events WHERE device_id=? AND event_id>? AND expires_at>? ORDER BY event_id LIMIT ?").bind(device).bind(position).bind(now).bind(page.limit).fetch_all(db).await?;
    let mut watermark = position;
    let mut items = Vec::new();
    for row in rows {
        watermark = row.get("event_id");
        items.push(json!({"event_id":watermark.to_string(),"session_id":row.get::<String,_>("session_id"),"session_revision":row.get::<i64,_>("session_revision"),"event_type":row.get::<String,_>("event_type"),"requested_grant":row.get::<String,_>("requested_grant"),"created_at":row.get::<i64,_>("created_at"),"expires_at":row.get::<i64,_>("expires_at")}));
    }
    Ok(
        json!({"items":items,"next_cursor":cursor::encode(key,p,"mailbox",watermark.to_string(),0,now)?,"poll_after_ms":2000,"polling_until":polling}),
    )
}
