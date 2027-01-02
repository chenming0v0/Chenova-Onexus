// SPDX-License-Identifier: AGPL-3.0-only
use super::{auth, input};
use crate::{
    crypto,
    error::{ApiError, ApiResult},
};
use serde_json::{Value, json};
use sqlx::{Row, SqliteConnection};

const ACCESS_TTL: i64 = 12 * 3600;
const REFRESH_TTL: i64 = 30 * 86_400;

async fn issue_access(db: &mut SqliteConnection, id: &str, now: i64) -> ApiResult<(String, Value)> {
    let token = crypto::token("a1_")?;
    let hash = crypto::digest(token.as_bytes());
    let expires_at = now + ACCESS_TTL;
    sqlx::query("INSERT INTO tokens(hash,account_id,expires_at) VALUES (?,?,?)")
        .bind(&hash)
        .bind(id)
        .bind(expires_at)
        .execute(&mut *db)
        .await?;
    let account = auth::account(db, id).await?;
    Ok((
        hash,
        json!({"access_token":token,"token_type":"Bearer","expires_at":expires_at,"account":account}),
    ))
}

pub(super) async fn issue(db: &mut SqliteConnection, id: &str, now: i64) -> ApiResult<Value> {
    // 每个长期登录占一个名额，续期期间并存的访问令牌共享这个名额。
    let count: i64 = sqlx::query_scalar(
        "SELECT (SELECT count(*) FROM account_refresh_sessions WHERE account_id=? AND expires_at>?) + (SELECT count(*) FROM tokens t WHERE t.account_id=? AND t.device_id IS NULL AND t.expires_at>? AND NOT EXISTS (SELECT 1 FROM account_refresh_sessions s WHERE s.current_access_hash=t.hash OR s.previous_access_hash=t.hash))",
    )
    .bind(id)
    .bind(now)
    .bind(id)
    .bind(now)
    .fetch_one(&mut *db)
    .await?;
    if count >= 32 {
        // 达到 32 个上限时优先淘汰最早到期的旧登录，避免用户在 30 天内被拒绝登录。
        let mut excess = count - 31;
        let deleted = sqlx::query(
            "DELETE FROM tokens WHERE hash IN (SELECT t.hash FROM tokens t WHERE t.account_id=? AND t.device_id IS NULL AND t.expires_at>? AND NOT EXISTS (SELECT 1 FROM account_refresh_sessions s WHERE s.current_access_hash=t.hash OR s.previous_access_hash=t.hash) ORDER BY t.expires_at ASC, t.hash ASC LIMIT ?)",
        )
        .bind(id)
        .bind(now)
        .bind(excess)
        .execute(&mut *db)
        .await?
        .rows_affected() as i64;
        excess -= deleted;
        if excess > 0 {
            sqlx::query(
                "DELETE FROM account_refresh_sessions WHERE refresh_hash IN (SELECT refresh_hash FROM account_refresh_sessions WHERE account_id=? AND expires_at>? ORDER BY expires_at ASC, refresh_hash ASC LIMIT ?)",
            )
            .bind(id)
            .bind(now)
            .bind(excess)
            .execute(&mut *db)
            .await?;
        }
    }
    let (access_hash, mut session) = issue_access(db, id, now).await?;
    let refresh = crypto::token("r1_")?;
    sqlx::query("INSERT INTO account_refresh_sessions(refresh_hash,account_id,expires_at,current_access_hash) VALUES(?,?,?,?)")
        .bind(crypto::digest(refresh.as_bytes())).bind(id).bind(now + REFRESH_TTL).bind(access_hash).execute(db).await?;
    session["refresh_token"] = json!(refresh);
    Ok(session)
}

fn refresh_hash(body: &Value) -> ApiResult<String> {
    input::fields(body, &["refresh_token"], &[])?;
    let token = input::string(body, "refresh_token")?;
    let encoded = token.strip_prefix("r1_").ok_or_else(ApiError::invalid)?;
    crypto::decode::<32>(encoded)?;
    Ok(crypto::digest(token.as_bytes()))
}

pub(super) async fn renew(db: &mut SqliteConnection, body: &Value, now: i64) -> ApiResult<Value> {
    let hash = refresh_hash(body)?;
    let row = sqlx::query("SELECT s.account_id,s.previous_access_hash FROM account_refresh_sessions s JOIN accounts a ON a.account_id=s.account_id WHERE s.refresh_hash=? AND s.expires_at>? AND a.active=1")
        .bind(&hash).bind(now).fetch_optional(&mut *db).await?.ok_or_else(ApiError::unauthenticated)?;
    let (access_hash, session) = issue_access(db, row.get("account_id"), now).await?;
    // 保留上一枚访问令牌，让并发请求与丢失响应后的重试都能完成。
    sqlx::query("DELETE FROM tokens WHERE hash=?")
        .bind(row.get::<Option<String>, _>("previous_access_hash"))
        .execute(&mut *db)
        .await?;
    sqlx::query("UPDATE account_refresh_sessions SET previous_access_hash=current_access_hash,current_access_hash=?,expires_at=? WHERE refresh_hash=?")
        .bind(access_hash).bind(now + REFRESH_TTL).bind(hash).execute(db).await?;
    Ok(session)
}

pub(super) async fn revoke(db: &mut SqliteConnection, body: &Value) -> ApiResult<()> {
    sqlx::query("DELETE FROM account_refresh_sessions WHERE refresh_hash=?")
        .bind(refresh_hash(body)?)
        .execute(db)
        .await?;
    Ok(())
}

pub(super) async fn logout(db: &mut SqliteConnection, p: &auth::Principal) -> ApiResult<()> {
    p.account_only()?;
    sqlx::query("DELETE FROM account_refresh_sessions WHERE current_access_hash=? OR previous_access_hash=?")
        .bind(&p.token_hash).bind(&p.token_hash).execute(&mut *db).await?;
    // 历史登录和未请求续期的客户端只持有单独的访问令牌。
    sqlx::query("DELETE FROM tokens WHERE hash=?")
        .bind(&p.token_hash)
        .execute(db)
        .await?;
    Ok(())
}
