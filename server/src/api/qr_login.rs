// SPDX-License-Identifier: AGPL-3.0-only
use super::{account_sessions, auth, input};
use crate::{
    crypto,
    error::{ApiError, ApiResult},
};
use serde_json::{Value, json};
use sqlx::{Row, SqliteConnection, sqlite::SqliteRow};

const TTL: i64 = 180;

pub(super) async fn create(db: &mut SqliteConnection, body: &Value, now: i64) -> ApiResult<Value> {
    input::fields(body, &["device_name"], &[])?;
    let name = input::string(body, "device_name")?;
    if !(1..=64).contains(&name.chars().count()) || name.chars().any(char::is_control) {
        return Err(ApiError::invalid());
    }
    let id = crypto::id()?;
    let secret = crypto::random::<32>()?;
    let code = loop {
        let n = u32::from_be_bytes(crypto::random()?);
        if n < u32::MAX - u32::MAX % 1_000_000 {
            break format!("{:06}", n % 1_000_000);
        }
    };
    sqlx::query("INSERT INTO qr_login_requests(request_id,claim_hash,device_name,verification_code,expires_at) VALUES(?,?,?,?,?)")
        .bind(&id).bind(crypto::digest(&secret)).bind(name).bind(&code).bind(now + TTL).execute(db).await?;
    Ok(
        json!({"request_id":id,"claim_secret":crypto::b64(&secret),"verification_code":code,"expires_at":now+TTL,"poll_interval_seconds":5}),
    )
}

fn live(row: &SqliteRow, now: i64) -> ApiResult<()> {
    if row.get::<i64, _>("expires_at") <= now || row.get::<String, _>("state") == "consumed" {
        return Err(ApiError::new(410, "CHALLENGE_EXPIRED"));
    }
    Ok(())
}

pub(super) async fn scan(
    db: &mut SqliteConnection,
    p: &auth::Principal,
    id: &str,
    body: &Value,
    now: i64,
    approve: bool,
) -> ApiResult<Value> {
    p.account_only()?;
    input::identifier(id, 32)?;
    let row = sqlx::query("SELECT * FROM qr_login_requests WHERE request_id=?")
        .bind(id)
        .fetch_optional(&mut *db)
        .await?
        .ok_or_else(ApiError::missing)?;
    live(&row, now)?;
    if row.get::<String, _>("state") != "pending" {
        return Err(ApiError::conflict());
    }
    let code: String = row.get("verification_code");
    if approve {
        input::fields(body, &["account_id", "verification_code"], &[])?;
        if input::string(body, "account_id")? != p.account
            || input::string(body, "verification_code")? != code
        {
            return Err(ApiError::conflict());
        }
        sqlx::query("UPDATE qr_login_requests SET state='approved',approved_account_id=?,approver_token_hash=? WHERE request_id=?")
            .bind(&p.account).bind(&p.token_hash).bind(id).execute(db).await?;
        return Ok(json!({"state":"approved"}));
    }
    Ok(
        json!({"request_id":id,"device_name":row.get::<String,_>("device_name"),"verification_code":code,"expires_at":row.get::<i64,_>("expires_at"),"account":auth::account(db,&p.account).await?}),
    )
}

pub(super) async fn claim(
    db: &mut SqliteConnection,
    id: &str,
    body: &Value,
    now: i64,
    cancel: bool,
    persistent: bool,
) -> ApiResult<Value> {
    input::identifier(id, 32)?;
    input::fields(body, &["claim_secret"], &[])?;
    let secret = crypto::decode::<32>(input::string(body, "claim_secret")?)
        .map_err(|_| ApiError::missing())?;
    let row = sqlx::query("SELECT * FROM qr_login_requests WHERE request_id=? AND claim_hash=?")
        .bind(id)
        .bind(crypto::digest(&secret))
        .fetch_optional(&mut *db)
        .await?
        .ok_or_else(ApiError::missing)?;
    live(&row, now)?;
    let state: String = row.get("state");
    if state == "cancelled" {
        return Err(ApiError::conflict());
    }
    if cancel {
        sqlx::query("UPDATE qr_login_requests SET state='cancelled',approved_account_id=NULL,approver_token_hash=NULL WHERE request_id=?").bind(id).execute(db).await?;
        return Ok(json!({"state":"cancelled"}));
    }
    if state == "pending" {
        return Ok(json!({"state":"pending"}));
    }
    // 领取与消费在同一事务内，并复核手机审批时使用的凭据是否仍有效。
    let account: String = sqlx::query_scalar("SELECT a.account_id FROM accounts a JOIN tokens t ON t.account_id=a.account_id WHERE a.account_id=? AND a.active=1 AND t.hash=? AND t.device_id IS NULL AND t.expires_at>?")
        .bind(row.get::<String,_>("approved_account_id")).bind(row.get::<String,_>("approver_token_hash")).bind(now).fetch_optional(&mut *db).await?.ok_or_else(ApiError::conflict)?;
    let login = account_sessions::issue(db, &account, now, persistent).await?;
    sqlx::query("UPDATE qr_login_requests SET state='consumed',approved_account_id=NULL,approver_token_hash=NULL WHERE request_id=?").bind(id).execute(db).await?;
    Ok(json!({"state":"complete","login":login}))
}
