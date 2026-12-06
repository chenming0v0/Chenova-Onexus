// SPDX-License-Identifier: AGPL-3.0-only
use super::{auth::Principal, input};
use crate::{
    crypto,
    error::{ApiError, ApiResult},
};
use serde_json::{Value, json};
use sqlx::{Row, SqliteConnection, sqlite::SqliteRow};

pub async fn issue(
    db: &mut SqliteConnection,
    p: &Principal,
    id: &str,
    body: &Value,
    now: i64,
) -> ApiResult<Value> {
    input::fields(body, &[], &[])?;
    if p.device_only()? != id {
        return Err(ApiError::missing());
    }
    let listening: i64 = sqlx::query_scalar("SELECT listening_until FROM devices WHERE device_id=? AND account_id=? AND revoked=0 AND lease_expires_at>?")
        .bind(id).bind(&p.account).bind(now).fetch_optional(&mut *db).await?.ok_or_else(ApiError::conflict)?;
    if listening <= now {
        return Err(ApiError::new(409, "DEVICE_OFFLINE"));
    }
    let code = crypto::device_code()?;
    let challenge = crypto::id()?;
    let expires = (now + 120).min(listening);
    sqlx::query("INSERT INTO assist_codes(device_id,challenge_id,code_digest,expires_at) VALUES(?,?,?,?) ON CONFLICT(device_id) DO UPDATE SET challenge_id=excluded.challenge_id,code_digest=excluded.code_digest,expires_at=excluded.expires_at")
        .bind(id).bind(&challenge).bind(crypto::digest(code.as_bytes())).bind(expires).execute(db).await?;
    Ok(json!({"verification_code":code,"challenge_id":challenge,"expires_at":expires}))
}

pub async fn redeem(
    db: &mut SqliteConnection,
    body: &Value,
    now: i64,
) -> ApiResult<(SqliteRow, String)> {
    let code = input::device_code(body, "target_device_code")?;
    let username = input::username_field(body, "target_username")?;
    let row = sqlx::query("SELECT d.*, c.challenge_id FROM assist_codes c JOIN devices d ON d.device_id=c.device_id JOIN accounts a ON a.account_id=d.account_id WHERE a.username=? AND a.active=1 AND d.revoked=0 AND c.code_digest=? AND c.expires_at>?")
        .bind(username).bind(crypto::digest(code.as_bytes())).bind(now).fetch_optional(&mut *db).await?.ok_or_else(||ApiError::new(401,"INVALID_CREDENTIALS"))?;
    let challenge: String = row.get("challenge_id");
    // 此删除与会话创建共用事务，失败的申请不会消费设备验证码。
    sqlx::query("DELETE FROM assist_codes WHERE challenge_id=?")
        .bind(&challenge)
        .execute(db)
        .await?;
    Ok((row, challenge))
}
