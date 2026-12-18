// SPDX-License-Identifier: AGPL-3.0-only
use super::{auth::Principal, input};
use crate::{
    crypto,
    error::{ApiError, ApiResult},
};
use serde_json::{Value, json};
use sqlx::{Row, SqliteConnection, sqlite::SqliteRow};

fn valid_custom(code: &str) -> bool {
    (8..=16).contains(&code.len())
        && code.bytes().all(|b| b.is_ascii_alphanumeric())
        && code.bytes().any(|b| b.is_ascii_digit())
        && code.bytes().any(|b| b.is_ascii_alphabetic())
}

pub async fn issue(
    db: &mut SqliteConnection,
    p: &Principal,
    id: &str,
    body: &Value,
    now: i64,
) -> ApiResult<Value> {
    if p.device_only()? != id {
        return Err(ApiError::missing());
    }
    if body.get("target_assist_id").is_some() {
        input::fields(body, &["target_assist_id", "target_device_code"], &[])?;
        let target = lookup(db, body, now).await?;
        if target.get::<String, _>("account_id") == p.account {
            return Err(ApiError::invalid());
        }
        return Ok(json!({"verified":true}));
    }
    input::fields(body, &[], &["custom_code", "custom_only", "disable"])?;
    if body.get("disable") == Some(&Value::Bool(true)) {
        sqlx::query("DELETE FROM assist_codes WHERE device_id=?")
            .bind(id)
            .execute(db)
            .await?;
        return Ok(json!({"disabled":true}));
    }
    let custom_only = body.get("custom_only") == Some(&Value::Bool(true));
    let custom = body
        .get("custom_code")
        .map(|_| input::string(body, "custom_code"))
        .transpose()?;
    if (custom_only && custom.is_none()) || custom.is_some_and(|code| !valid_custom(code)) {
        return Err(ApiError::invalid());
    }
    let listening: i64 = sqlx::query_scalar("SELECT listening_until FROM devices WHERE device_id=? AND account_id=? AND revoked=0 AND lease_expires_at>?")
        .bind(id).bind(&p.account).bind(now).fetch_optional(&mut *db).await?.ok_or_else(ApiError::conflict)?;
    if listening <= now {
        return Err(ApiError::new(409, "DEVICE_OFFLINE"));
    }
    // 仅首次签发时分配公开编号，唯一索引负责处理并发冲突。
    let mut assist_id = None;
    for _ in 0..8 {
        let number = u32::from_be_bytes(crypto::random::<4>()?) % 900_000_000 + 100_000_000;
        assist_id = sqlx::query_scalar::<_, String>(
            "UPDATE OR IGNORE devices SET assist_id=coalesce(assist_id,?) WHERE device_id=? RETURNING assist_id",
        )
        .bind(number.to_string())
        .bind(id)
        .fetch_optional(&mut *db)
        .await?;
        if assist_id.is_some() {
            break;
        }
    }
    let assist_id = assist_id.ok_or_else(ApiError::conflict)?;
    let custom_hash = match custom {
        Some(code) => Some(crypto::hash_password(code.to_owned()).await?),
        None => None,
    };
    let code = crypto::device_code()?;
    let digest = if custom_only {
        crypto::id()?
    } else {
        crypto::digest(code.as_bytes())
    };
    let challenge = crypto::id()?;
    let expires = (now + 120).min(listening);
    sqlx::query("INSERT INTO assist_codes(device_id,challenge_id,code_digest,expires_at,custom_hash) VALUES(?,?,?,?,?) ON CONFLICT(device_id) DO UPDATE SET challenge_id=excluded.challenge_id,code_digest=excluded.code_digest,expires_at=excluded.expires_at,custom_hash=excluded.custom_hash")
        .bind(id).bind(&challenge).bind(digest).bind(expires).bind(custom_hash).execute(db).await?;
    Ok(
        json!({"assist_id":assist_id,"verification_code":code,"challenge_id":challenge,"expires_at":expires}),
    )
}

async fn lookup(db: &mut SqliteConnection, body: &Value, now: i64) -> ApiResult<SqliteRow> {
    let code = input::string(body, "target_device_code")?;
    if !valid_custom(code) {
        input::device_code(body, "target_device_code")?;
    }
    if body.get("target_assist_id").is_some() {
        let id = input::string(body, "target_assist_id")?;
        if id.len() != 9 || !id.bytes().all(|b| b.is_ascii_digit()) {
            return Err(ApiError::invalid());
        }
        let row = sqlx::query("SELECT d.*, c.challenge_id, c.custom_hash, c.code_digest=? AS temporary_match FROM assist_codes c JOIN devices d ON d.device_id=c.device_id JOIN accounts a ON a.account_id=d.account_id WHERE d.assist_id=? AND a.active=1 AND d.revoked=0 AND c.expires_at>?")
            .bind(crypto::digest(code.as_bytes())).bind(id).bind(now).fetch_optional(&mut *db).await?.ok_or_else(||ApiError::new(401,"INVALID_CREDENTIALS"))?;
        if row.get::<bool, _>("temporary_match") {
            return Ok(row);
        }
        if let Some(hash) = row.get::<Option<String>, _>("custom_hash") {
            if crypto::check_password(code.to_owned(), hash).await? {
                return Ok(row);
            }
        }
        return Err(ApiError::new(401, "INVALID_CREDENTIALS"));
    }
    let username = input::username_field(body, "target_username")?;
    let row = sqlx::query("SELECT d.*, c.challenge_id FROM assist_codes c JOIN devices d ON d.device_id=c.device_id JOIN accounts a ON a.account_id=d.account_id WHERE a.username=? AND a.active=1 AND d.revoked=0 AND c.code_digest=? AND c.expires_at>?")
        .bind(username).bind(crypto::digest(code.as_bytes())).bind(now).fetch_optional(&mut *db).await?.ok_or_else(||ApiError::new(401,"INVALID_CREDENTIALS"))?;
    Ok(row)
}

pub async fn redeem(
    db: &mut SqliteConnection,
    body: &Value,
    now: i64,
) -> ApiResult<(SqliteRow, String)> {
    let row = lookup(db, body, now).await?;
    let challenge: String = row.get("challenge_id");
    // 此删除与会话创建共用事务，失败的申请不会消费设备验证码。
    sqlx::query("DELETE FROM assist_codes WHERE challenge_id=?")
        .bind(&challenge)
        .execute(db)
        .await?;
    Ok((row, challenge))
}
