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
    input::fields(body, &[], &[])?;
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
    let code = crypto::device_code()?;
    let challenge = crypto::id()?;
    let expires = (now + 120).min(listening);
    sqlx::query("INSERT INTO assist_codes(device_id,challenge_id,code_digest,expires_at) VALUES(?,?,?,?) ON CONFLICT(device_id) DO UPDATE SET challenge_id=excluded.challenge_id,code_digest=excluded.code_digest,expires_at=excluded.expires_at")
        .bind(id).bind(&challenge).bind(crypto::digest(code.as_bytes())).bind(expires).execute(db).await?;
    Ok(
        json!({"assist_id":assist_id,"verification_code":code,"challenge_id":challenge,"expires_at":expires}),
    )
}

async fn lookup(db: &mut SqliteConnection, body: &Value, now: i64) -> ApiResult<SqliteRow> {
    let code = input::device_code(body, "target_device_code")?;
    let (column, target) = if body.get("target_assist_id").is_some() {
        let id = input::string(body, "target_assist_id")?;
        if id.len() != 9 || !id.bytes().all(|b| b.is_ascii_digit()) {
            return Err(ApiError::invalid());
        }
        ("d.assist_id", id.to_owned())
    } else {
        (
            "a.username",
            input::username_field(body, "target_username")?.to_owned(),
        )
    };
    let row = sqlx::query(&format!("SELECT d.*, c.challenge_id FROM assist_codes c JOIN devices d ON d.device_id=c.device_id JOIN accounts a ON a.account_id=d.account_id WHERE {column}=? AND a.active=1 AND d.revoked=0 AND c.code_digest=? AND c.expires_at>?"))
        .bind(target).bind(crypto::digest(code.as_bytes())).bind(now).fetch_optional(&mut *db).await?.ok_or_else(||ApiError::new(401,"INVALID_CREDENTIALS"))?;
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
