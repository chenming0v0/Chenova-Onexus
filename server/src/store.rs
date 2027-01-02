// SPDX-License-Identifier: AGPL-3.0-only
use crate::{
    DeployResult,
    config::Config,
    crypto,
    error::{ApiError, ApiResult},
};
use sqlx::{
    Row, SqliteConnection, SqlitePool,
    sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions},
};
use std::time::Duration;

pub async fn open(config: &Config) -> DeployResult<SqlitePool> {
    let options = SqliteConnectOptions::new()
        .filename(&config.database)
        .create_if_missing(true)
        .foreign_keys(true)
        .journal_mode(SqliteJournalMode::Wal)
        .busy_timeout(Duration::from_secs(5));
    // 单实例单连接串行事务，鉴权、CAS、通知与撤销共享同一提交点。
    let pool = SqlitePoolOptions::new()
        .max_connections(1)
        .acquire_timeout(Duration::from_secs(10))
        .connect_with(options)
        .await?;
    let mut tx = pool.begin().await?;
    let version: i64 = sqlx::query_scalar("PRAGMA user_version")
        .fetch_one(&mut *tx)
        .await?;
    if version > 12 {
        return Err("数据库版本高于当前程序".into());
    }
    if version == 0 {
        sqlx::raw_sql(include_str!("../migrations/0001_init.sql"))
            .execute(&mut *tx)
            .await?;
    }
    if version < 2 {
        sqlx::raw_sql(include_str!("../migrations/0002_transport_identity.sql"))
            .execute(&mut *tx)
            .await?;
    }
    if version < 3 {
        sqlx::raw_sql(include_str!("../migrations/0003_session_grant.sql"))
            .execute(&mut *tx)
            .await?;
    }
    if version < 4 {
        sqlx::raw_sql(include_str!("../migrations/0004_media_lease.sql"))
            .execute(&mut *tx)
            .await?;
    }
    if version < 5 {
        sqlx::raw_sql(include_str!("../migrations/0005_pairing_credentials.sql"))
            .execute(&mut *tx)
            .await?;
    }
    if version < 6 {
        sqlx::raw_sql(include_str!("../migrations/0006_device_verification.sql"))
            .execute(&mut *tx)
            .await?;
    }
    if version < 7 {
        sqlx::raw_sql(include_str!("../migrations/0007_qr_login.sql"))
            .execute(&mut *tx)
            .await?;
    }
    if version < 8 {
        sqlx::raw_sql(include_str!("../migrations/0008_device_assist.sql"))
            .execute(&mut *tx)
            .await?;
    }
    if version < 9 {
        sqlx::raw_sql(include_str!("../migrations/0009_session_routes.sql"))
            .execute(&mut *tx)
            .await?;
    }
    if version < 10 {
        sqlx::raw_sql(include_str!("../migrations/0010_account_refresh.sql"))
            .execute(&mut *tx)
            .await?;
    }
    if version < 11 {
        sqlx::raw_sql(include_str!("../migrations/0011_assist_id.sql"))
            .execute(&mut *tx)
            .await?;
    }
    if version < 12 {
        sqlx::raw_sql(include_str!("../migrations/0012_assist_custom.sql"))
            .execute(&mut *tx)
            .await?;
    }
    let exists: i64 = sqlx::query_scalar("SELECT count(*) FROM instance")
        .fetch_one(&mut *tx)
        .await?;
    if exists == 0 {
        let dummy = crypto::hash_password(crypto::token("")?).await?;
        sqlx::query("INSERT INTO instance VALUES (1,?,?,?)")
            .bind(crypto::id()?)
            .bind(crypto::token("")?)
            .bind(dummy)
            .execute(&mut *tx)
            .await?;
    }
    for hash in &config.invite_hashes {
        sqlx::query("INSERT OR IGNORE INTO invites(hash) VALUES (?)")
            .bind(hash)
            .execute(&mut *tx)
            .await?;
    }
    tx.commit().await?;
    Ok(pool)
}
pub async fn rate(
    db: &mut SqliteConnection,
    key: &str,
    limit: i64,
    seconds: i64,
    now: i64,
) -> ApiResult<()> {
    let row = sqlx::query("SELECT count,expires_at FROM rate_limits WHERE key=?")
        .bind(key)
        .fetch_optional(&mut *db)
        .await?;
    if let Some(row) = row {
        if row.get::<i64, _>("expires_at") > now && row.get::<i64, _>("count") >= limit {
            return Err(ApiError::rate(row.get::<i64, _>("expires_at") - now));
        }
    }
    let size: i64 = sqlx::query_scalar("SELECT count(*) FROM rate_limits")
        .fetch_one(&mut *db)
        .await?;
    if size >= 20000 {
        return Err(ApiError::rate(60));
    }
    sqlx::query("INSERT INTO rate_limits VALUES (?,1,?) ON CONFLICT(key) DO UPDATE SET count=CASE WHEN expires_at<=? THEN 1 ELSE count+1 END, expires_at=CASE WHEN expires_at<=? THEN excluded.expires_at ELSE expires_at END")
        .bind(key).bind(now+seconds).bind(now).bind(now).execute(db).await?;
    Ok(())
}
pub async fn event(
    db: &mut SqliteConnection,
    device: &str,
    session: &str,
    revision: i64,
    kind: &str,
    now: i64,
) -> ApiResult<()> {
    sqlx::query("INSERT INTO events(device_id,session_id,session_revision,event_type,created_at,expires_at,requested_grant) SELECT ?,session_id,?,?,?,?,requested_grant FROM sessions WHERE session_id=?")
        .bind(device).bind(revision).bind(kind).bind(now).bind(now+300).bind(session).execute(&mut *db).await?;
    sqlx::query("UPDATE devices SET mailbox_floor=max(mailbox_floor,coalesce((SELECT max(event_id) FROM (SELECT event_id FROM events WHERE device_id=? ORDER BY event_id DESC LIMIT -1 OFFSET 128)),0)) WHERE device_id=?")
        .bind(device).bind(device).execute(&mut *db).await?;
    sqlx::query("DELETE FROM events WHERE device_id=? AND event_id<=(SELECT mailbox_floor FROM devices WHERE device_id=?)").bind(device).bind(device).execute(db).await?;
    Ok(())
}
pub async fn terminate(
    db: &mut SqliteConnection,
    session: &str,
    state: &str,
    reason: Option<&str>,
    now: i64,
) -> ApiResult<()> {
    let row =
        sqlx::query("SELECT initiator,target,revision,state FROM sessions WHERE session_id=?")
            .bind(session)
            .fetch_one(&mut *db)
            .await?;
    if !["pending", "accepted"].contains(&row.get::<String, _>("state").as_str()) {
        return Ok(());
    }
    let revision = row.get::<i64, _>("revision") + 1;
    sqlx::query("UPDATE sessions SET state=?,revision=?,terminal_at=?,route_offer=NULL,context_id=NULL,admission_secret=NULL,admission_expires_at=NULL,close_reason=? WHERE session_id=?")
        .bind(state).bind(revision).bind(now).bind(reason).bind(session).execute(&mut *db).await?;
    sqlx::query("DELETE FROM candidates WHERE session_id=?")
        .bind(session)
        .execute(&mut *db)
        .await?;
    let kind = match state {
        "expired" => "session_expired",
        "rejected" => "session_rejected",
        _ => "session_closed",
    };
    for device in [
        row.get::<String, _>("initiator"),
        row.get::<String, _>("target"),
    ] {
        event(db, &device, session, revision, kind, now).await?;
    }
    Ok(())
}
pub async fn revoke_device_sessions(
    db: &mut SqliteConnection,
    device: &str,
    now: i64,
) -> ApiResult<()> {
    sqlx::query("DELETE FROM assist_codes WHERE device_id=?")
        .bind(device)
        .execute(&mut *db)
        .await?;
    let ids: Vec<String> = sqlx::query_scalar("SELECT session_id FROM sessions WHERE (initiator=? OR target=?) AND state IN ('pending','accepted')").bind(device).bind(device).fetch_all(&mut *db).await?;
    for id in ids {
        terminate(db, &id, "closed", Some("device_revoked"), now).await?;
    }
    sqlx::query("DELETE FROM tokens WHERE device_id=?")
        .bind(device)
        .execute(&mut *db)
        .await?;
    sqlx::query(
        "UPDATE devices SET lease_expires_at=0,listening_until=0,polling_until=0 WHERE device_id=?",
    )
    .bind(device)
    .execute(db)
    .await?;
    Ok(())
}
pub async fn maintain(db: &mut SqliteConnection, now: i64) -> ApiResult<()> {
    let expired = sqlx::query("SELECT session_id,expires_at FROM sessions WHERE state IN ('pending','accepted') AND expires_at<=?").bind(now).fetch_all(&mut *db).await?;
    for row in expired {
        // 以原到期时间开始保留期，停机重启不延长旧会话寿命。
        terminate(
            db,
            &row.get::<String, _>("session_id"),
            "expired",
            None,
            row.get("expires_at"),
        )
        .await?;
    }
    sqlx::query("UPDATE sessions SET context_id=NULL,admission_secret=NULL,admission_expires_at=NULL WHERE admission_expires_at<=?").bind(now).execute(&mut *db).await?;
    sqlx::query("UPDATE devices SET mailbox_floor=max(mailbox_floor,coalesce((SELECT max(event_id) FROM events WHERE device_id=devices.device_id AND expires_at<=?),0))").bind(now).execute(&mut *db).await?;
    for sql in [
        "DELETE FROM sponsored_routes WHERE expires_at<=?",
        "DELETE FROM assist_codes WHERE expires_at<=?",
        "DELETE FROM events WHERE expires_at<=?",
        "DELETE FROM idempotency WHERE expires_at<=?",
        "DELETE FROM rate_limits WHERE expires_at<=?",
    ] {
        sqlx::query(sql).bind(now).execute(&mut *db).await?;
    }
    sqlx::query("DELETE FROM qr_login_requests WHERE expires_at<=?")
        .bind(now - 300)
        .execute(&mut *db)
        .await?;
    sqlx::query("DELETE FROM challenges WHERE expires_at<=?")
        .bind(now - 300)
        .execute(&mut *db)
        .await?;
    sqlx::query("DELETE FROM sessions WHERE terminal_at<=?")
        .bind(now - 300)
        .execute(db)
        .await?;
    Ok(())
}

/// 清理需要同步到 D1 的过期凭据，降低高频维护事务对 D1 的写入压力。
pub async fn purge_persistent(db: &mut SqliteConnection, now: i64) -> ApiResult<()> {
    for sql in [
        "DELETE FROM tokens WHERE expires_at<=?",
        "DELETE FROM account_refresh_sessions WHERE expires_at<=?",
    ] {
        sqlx::query(sql).bind(now).execute(&mut *db).await?;
    }
    Ok(())
}
