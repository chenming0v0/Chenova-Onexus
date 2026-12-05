// SPDX-License-Identifier: AGPL-3.0-only
use super::input;
use crate::{
    config::Config,
    crypto,
    error::{ApiError, ApiResult},
    store,
};
use axum::http::HeaderMap;
use serde_json::{Value, json};
use sqlx::{Row, SqliteConnection};

pub struct Principal {
    pub account: String,
    pub device: Option<String>,
    pub token_hash: String,
}
impl Principal {
    pub fn account_only(&self) -> ApiResult<()> {
        if self.device.is_some() {
            Err(ApiError::forbidden())
        } else {
            Ok(())
        }
    }
    pub fn device_only(&self) -> ApiResult<&str> {
        self.device.as_deref().ok_or_else(ApiError::forbidden)
    }
}
pub async fn authenticate(
    db: &mut SqliteConnection,
    headers: &HeaderMap,
    now: i64,
) -> ApiResult<Principal> {
    let token = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer "))
        .ok_or_else(ApiError::unauthenticated)?;
    if token.len() != 46
        || !(token.starts_with("a1_") || token.starts_with("d1_"))
        || crypto::decode::<32>(&token[3..]).is_err()
    {
        return Err(ApiError::unauthenticated());
    }
    let hash = crypto::digest(token.as_bytes());
    let row=sqlx::query("SELECT t.account_id,t.device_id FROM tokens t JOIN accounts a ON a.account_id=t.account_id LEFT JOIN devices d ON d.device_id=t.device_id WHERE t.hash=? AND t.expires_at>? AND a.active=1 AND (t.device_id IS NULL OR (d.revoked=0 AND d.account_id=t.account_id))")
        .bind(&hash).bind(now).fetch_optional(db).await?.ok_or_else(ApiError::unauthenticated)?;
    let device: Option<String> = row.get("device_id");
    if token.starts_with("d1_") != device.is_some() {
        return Err(ApiError::unauthenticated());
    }
    Ok(Principal {
        account: row.get("account_id"),
        device,
        token_hash: hash,
    })
}
pub async fn account(db: &mut SqliteConnection, id: &str) -> ApiResult<Value> {
    let row = sqlx::query(
        "SELECT account_id,username,created_at FROM accounts WHERE account_id=? AND active=1",
    )
    .bind(id)
    .fetch_optional(db)
    .await?
    .ok_or_else(ApiError::unauthenticated)?;
    Ok(
        json!({"account_id":row.get::<String,_>("account_id"),"username":row.get::<String,_>("username"),"created_at":row.get::<i64,_>("created_at")}),
    )
}
pub async fn register(
    db: &mut SqliteConnection,
    config: &Config,
    body: &Value,
    now: i64,
) -> ApiResult<Value> {
    input::fields(body, &["username", "password"], &["invite_code"])?;
    let name = input::username(body)?;
    let password = input::registration_password(body)?;
    if let Some(code) = body.get("invite_code") {
        let code = code.as_str().ok_or_else(ApiError::invalid)?;
        if !(16..=128).contains(&code.chars().count()) {
            return Err(ApiError::invalid());
        }
    }
    if config.registration_mode == "closed" {
        return Err(ApiError::new(403, "REGISTRATION_CLOSED"));
    }
    let exists: i64 = sqlx::query_scalar("SELECT count(*) FROM accounts WHERE username=?")
        .bind(name)
        .fetch_one(&mut *db)
        .await?;
    if exists > 0 {
        return Err(ApiError::new(409, "USERNAME_TAKEN"));
    }
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM accounts")
        .fetch_one(&mut *db)
        .await?;
    if count >= 10000 {
        return Err(ApiError::quota());
    }
    if config.registration_mode == "invite" {
        let code = body
            .get("invite_code")
            .and_then(Value::as_str)
            .ok_or_else(|| ApiError::new(403, "INVITE_INVALID"))?;
        let changed = sqlx::query("UPDATE invites SET consumed=1 WHERE hash=? AND consumed=0")
            .bind(crypto::digest(code.as_bytes()))
            .execute(&mut *db)
            .await?
            .rows_affected();
        if changed != 1 {
            return Err(ApiError::new(403, "INVITE_INVALID"));
        }
    }
    let hash = crypto::hash_password(password).await?;
    let id = crypto::id()?;
    sqlx::query(
        "INSERT INTO accounts(account_id,username,password_hash,created_at) VALUES (?,?,?,?)",
    )
    .bind(&id)
    .bind(name)
    .bind(hash)
    .bind(now)
    .execute(&mut *db)
    .await?;
    account(db, &id).await
}
pub async fn login(db: &mut SqliteConnection, body: &Value, now: i64) -> ApiResult<Value> {
    input::fields(body, &["username", "password"], &[])?;
    let name = input::username(body)?;
    let password = input::password(body)?;
    let row = sqlx::query("SELECT account_id,password_hash,active FROM accounts WHERE username=?")
        .bind(name)
        .fetch_optional(&mut *db)
        .await?;
    let hash = match &row {
        Some(r) => r.get("password_hash"),
        None => {
            sqlx::query_scalar::<_, String>("SELECT dummy_password FROM instance WHERE singleton=1")
                .fetch_one(&mut *db)
                .await?
        }
    };
    let valid = crypto::check_password(password, hash).await?;
    let row = row
        .filter(|r| r.get::<i64, _>("active") == 1 && valid)
        .ok_or_else(|| ApiError::new(401, "INVALID_CREDENTIALS"))?;
    let id: String = row.get("account_id");
    issue_account_token(db, &id, now).await
}
pub(super) async fn issue_account_token(
    db: &mut SqliteConnection,
    id: &str,
    now: i64,
) -> ApiResult<Value> {
    let count: i64 =
        sqlx::query_scalar("SELECT count(*) FROM tokens WHERE account_id=? AND device_id IS NULL")
            .bind(id)
            .fetch_one(&mut *db)
            .await?;
    if count >= 32 {
        return Err(ApiError::quota());
    }
    let token = crypto::token("a1_")?;
    sqlx::query("INSERT INTO tokens(hash,account_id,expires_at) VALUES (?,?,?)")
        .bind(crypto::digest(token.as_bytes()))
        .bind(id)
        .bind(now + 86400)
        .execute(&mut *db)
        .await?;
    Ok(
        json!({"access_token":token,"token_type":"Bearer","expires_at":now+86400,"account":account(db,id).await?}),
    )
}
pub async fn limits(
    db: &mut SqliteConnection,
    p: Option<&Principal>,
    ip: &str,
    operation: &str,
    body: &Value,
    now: i64,
) -> ApiResult<()> {
    if let Some(p) = p {
        store::rate(
            db,
            &format!("principal:{}", super::cursor::subject(p)),
            60,
            60,
            now,
        )
        .await?;
    }
    match operation {
        "register_account" => store::rate(db, &format!("register:{ip}"), 5, 3600, now).await?,
        "login" => {
            store::rate(db, &format!("login:{ip}"), 60, 60, now).await?;
            let name = input::username(body)?;
            store::rate(db, &format!("login:{ip}:{name}"), 10, 60, now).await?;
        }
        "get_health" | "get_capabilities" | "get_relay_config" | "get_relay_registry" => {
            store::rate(db, &format!("meta:{ip}"), 60, 60, now).await?
        }
        "create_qr_login" => store::rate(db, &format!("qr-create:{ip}"), 5, 60, now).await?,
        "issue_punch_grant" => {
            store::rate(
                db,
                &format!(
                    "punch:{}",
                    p.ok_or_else(ApiError::unauthenticated)?.device_only()?
                ),
                6,
                60,
                now,
            )
            .await?
        }
        "create_device_challenge" | "register_device" => {
            store::rate(
                db,
                &format!(
                    "enroll:{}",
                    p.ok_or_else(ApiError::unauthenticated)?.account
                ),
                10,
                60,
                now,
            )
            .await?
        }
        "create_session" => {
            store::rate(
                db,
                &format!(
                    "create:{}",
                    p.ok_or_else(ApiError::unauthenticated)?.device_only()?
                ),
                10,
                60,
                now,
            )
            .await?
        }
        "poll_mailbox" | "renew_device_lease" => {
            store::rate(
                db,
                &format!(
                    "{operation}:{}",
                    p.ok_or_else(ApiError::unauthenticated)?.device_only()?
                ),
                1,
                if operation == "renew_device_lease" {
                    30
                } else {
                    2
                },
                now,
            )
            .await?
        }
        _ => {}
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use sqlx::Connection;

    #[tokio::test]
    async fn existing_password_still_authenticates() {
        let mut db = SqliteConnection::connect(":memory:").await.unwrap();
        sqlx::raw_sql(include_str!("../../migrations/0001_init.sql"))
            .execute(&mut db)
            .await
            .unwrap();
        let hash = crypto::hash_password("legacy-password-12".into())
            .await
            .unwrap();
        sqlx::query(
            "INSERT INTO accounts(account_id,username,password_hash,created_at) VALUES (?,?,?,?)",
        )
        .bind("0123456789abcdef0123456789abcdef")
        .bind("legacy_user")
        .bind(hash)
        .bind(1)
        .execute(&mut db)
        .await
        .unwrap();
        let body = json!({"username":"legacy_user","password":"legacy-password-12"});
        assert!(input::registration_password(&body).is_err());
        let response = login(&mut db, &body, 2).await.unwrap();
        assert_eq!(response["account"]["username"], "legacy_user");
        let wrong = json!({"username":"legacy_user","password":"another-old-password"});
        assert_eq!(login(&mut db, &wrong, 2).await.unwrap_err().status, 401);
    }
}
