// SPDX-License-Identifier: AGPL-3.0-only
use super::{auth::Principal, input, snapshot};
use crate::{
    error::{ApiError, ApiResult},
    store,
};
use serde_json::Value;
use sqlx::{Row, SqliteConnection};

pub const LEASE_SECONDS: i64 = 120;
pub const MAX_SECONDS: i64 = 28800;

pub async fn initialize(
    db: &mut SqliteConnection,
    id: &str,
    grant: &str,
    now: i64,
) -> ApiResult<()> {
    let media = grant == "media_session";
    sqlx::query("UPDATE sessions SET coordination_expires_at=?,media_lease_max_expires_at=?,initiator_lease_expires_at=?,target_lease_expires_at=? WHERE session_id=?")
        .bind(now + 120).bind(media.then_some(now + MAX_SECONDS))
        .bind(media.then_some(now + LEASE_SECONDS)).bind(media.then_some(now + LEASE_SECONDS))
        .bind(id).execute(db).await?;
    Ok(())
}

pub async fn renew(
    db: &mut SqliteConnection,
    p: &Principal,
    id: &str,
    body: &Value,
    now: i64,
) -> ApiResult<Value> {
    let device = p.device_only()?;
    input::fields(body, &["expected_grant", "lease_generation"], &[])?;
    input::choice(body, "expected_grant", &["media_session"])?;
    let generation = input::number(body, "lease_generation", 1, 2147483647)?;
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
    let initiator: String = row.get("initiator");
    let target: String = row.get("target");
    // 两端身份和当前凭据在同一请求事务内检查；恢复登记会先撤销旧会话。
    let peers: i64 = sqlx::query_scalar("SELECT count(*) FROM devices d WHERE d.device_id IN (?,?) AND d.account_id=? AND d.revoked=0 AND EXISTS(SELECT 1 FROM tokens t WHERE t.device_id=d.device_id AND t.account_id=d.account_id AND t.expires_at>?)")
        .bind(&initiator).bind(&target).bind(&p.account).bind(now).fetch_one(&mut *db).await?;
    if peers != 2 {
        return Err(ApiError::conflict());
    }
    let role = if device == initiator {
        "initiator"
    } else {
        "target"
    };
    let previous: i64 = row.get(format!("{role}_lease_generation").as_str());
    if generation != previous && generation != previous + 1 {
        return Err(ApiError::conflict());
    }
    let maximum: i64 = row.get("media_lease_max_expires_at");
    if maximum <= now {
        return Err(ApiError::new(410, "SESSION_EXPIRED"));
    }
    if generation == previous {
        return snapshot::snapshot(db, &row, now).await;
    }
    let mut a: i64 = row.get("initiator_lease_expires_at");
    let mut b: i64 = row.get("target_lease_expires_at");
    let until = (now + LEASE_SECONDS).min(maximum);
    if device == initiator {
        a = a.max(until);
    } else {
        b = b.max(until);
    }
    let revision = row.get::<i64, _>("revision") + 1;
    sqlx::query("UPDATE sessions SET initiator_lease_expires_at=?,target_lease_expires_at=?,initiator_lease_generation=?,target_lease_generation=?,expires_at=?,revision=? WHERE session_id=?")
        .bind(a).bind(b)
        .bind(if device == initiator { generation } else { row.get::<i64,_>("initiator_lease_generation") })
        .bind(if device == target { generation } else { row.get::<i64,_>("target_lease_generation") })
        .bind(a.min(b).min(maximum)).bind(revision).bind(id).execute(&mut *db).await?;
    for peer in [&initiator, &target] {
        sqlx::query("UPDATE devices SET polling_until=max(polling_until,?) WHERE device_id=?")
            .bind(a.min(b).min(maximum))
            .bind(peer)
            .execute(&mut *db)
            .await?;
        store::event(db, peer, id, revision, "session_lease_renewed", now).await?;
    }
    let latest = snapshot::visible(db, p, id).await?;
    snapshot::snapshot(db, &latest, now).await
}

pub async fn revoke(
    db: &mut SqliteConnection,
    p: &Principal,
    id: &str,
    now: i64,
) -> ApiResult<Value> {
    let row = snapshot::visible(db, p, id).await?;
    if row.get::<String, _>("requested_grant") != "media_session" {
        return Err(ApiError::conflict());
    }
    // 撤销无修订号竞争；已终止会话原样返回，绝不恢复授权。
    store::terminate(db, id, "closed", Some("user_cancelled"), now).await?;
    let latest = snapshot::visible(db, p, id).await?;
    snapshot::snapshot(db, &latest, now).await
}
