// SPDX-License-Identifier: AGPL-3.0-only
use super::{Page, auth::Principal, cursor, input};
use crate::{
    config::Config,
    crypto,
    error::{ApiError, ApiResult},
    store,
};
use serde_json::{Value, json};
use sqlx::{Row, SqliteConnection, sqlite::SqliteRow};

pub fn identity(public: &str) -> ApiResult<Value> {
    Ok(
        json!({"algorithm":"Ed25519","public_key":public,"fingerprint_sha256":crypto::digest(&crypto::public_key(public)?)}),
    )
}
pub fn snapshot(row: &SqliteRow, now: i64) -> ApiResult<Value> {
    let online = row.get::<i64, _>("revoked") == 0 && row.get::<i64, _>("lease_expires_at") > now;
    Ok(
        json!({"device_id":row.get::<String,_>("device_id"),"device_code":row.get::<String,_>("device_code"),"display_name":row.get::<String,_>("display_name"),"platform":row.get::<String,_>("platform"),"identity_key":identity(&row.get::<String,_>("public_key"))?,"online":online,"accepting_sessions":online&&row.get::<i64,_>("listening_until")>now,"lease_expires_at":row.get::<i64,_>("lease_expires_at"),"created_at":row.get::<i64,_>("created_at")}),
    )
}
pub async fn owned(
    db: &mut SqliteConnection,
    p: &Principal,
    id: &str,
    tombstone: bool,
) -> ApiResult<SqliteRow> {
    input::identifier(id, 64)?;
    let row = sqlx::query("SELECT * FROM devices WHERE device_id=? AND account_id=?")
        .bind(id)
        .bind(&p.account)
        .fetch_optional(db)
        .await?
        .ok_or_else(ApiError::missing)?;
    if !tombstone && row.get::<i64, _>("revoked") != 0 {
        return Err(ApiError::missing());
    }
    Ok(row)
}
pub async fn challenge(
    db: &mut SqliteConnection,
    p: &Principal,
    config: &Config,
    body: &Value,
    now: i64,
) -> ApiResult<Value> {
    p.account_only()?;
    input::fields(body, &["device_id", "identity_key"], &[])?;
    let (device, public) = input::identity(body)?;
    let owner: Option<String> =
        sqlx::query_scalar("SELECT account_id FROM devices WHERE device_id=?")
            .bind(device)
            .fetch_optional(&mut *db)
            .await?;
    if owner.is_some_and(|a| a != p.account) {
        return Err(ApiError::new(409, "DEVICE_ID_CONFLICT"));
    }
    let count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM challenges WHERE account_id=? AND consumed=0 AND expires_at>?",
    )
    .bind(&p.account)
    .bind(now)
    .fetch_one(&mut *db)
    .await?;
    if count >= 3 {
        return Err(ApiError::quota());
    }
    let instance: String = sqlx::query_scalar("SELECT instance_id FROM instance WHERE singleton=1")
        .fetch_one(&mut *db)
        .await?;
    let id = crypto::id()?;
    let nonce = crypto::random::<32>()?;
    let signing = crypto::signing_input(
        &instance,
        &config.https_origin,
        &p.account,
        &id,
        &nonce,
        now + 60,
        device,
        &crypto::public_key(public)?,
    )?;
    sqlx::query("INSERT INTO challenges(challenge_id,account_id,device_id,public_key,signing_input,expires_at) VALUES (?,?,?,?,?,?)")
        .bind(&id).bind(&p.account).bind(device).bind(public).bind(&signing).bind(now+60).execute(db).await?;
    Ok(
        json!({"challenge_id":id,"nonce":crypto::b64(&nonce),"expires_at":now+60,"server_instance_id":instance,"normalized_https_origin":config.https_origin,"account_subject":p.account,"device_id":device,"identity_key":body["identity_key"],"signing_input":signing}),
    )
}
pub async fn register(
    db: &mut SqliteConnection,
    p: &Principal,
    body: &Value,
    now: i64,
) -> ApiResult<(u16, Value)> {
    p.account_only()?;
    input::fields(
        body,
        &[
            "challenge_id",
            "device_id",
            "identity_key",
            "proof",
            "display_name",
            "platform",
        ],
        &[],
    )?;
    let challenge = input::string(body, "challenge_id")?;
    input::identifier(challenge, 32)?;
    let (device, public) = input::identity(body)?;
    let name = input::display(body)?;
    let platform = input::choice(body, "platform", &["windows", "android"])?;
    let row = sqlx::query("SELECT * FROM challenges WHERE challenge_id=? AND account_id=?")
        .bind(challenge)
        .bind(&p.account)
        .fetch_optional(&mut *db)
        .await?
        .ok_or_else(|| ApiError::new(410, "CHALLENGE_EXPIRED"))?;
    if row.get::<i64, _>("expires_at") <= now || row.get::<i64, _>("consumed") != 0 {
        return Err(ApiError::new(410, "CHALLENGE_EXPIRED"));
    }
    if row.get::<String, _>("device_id") != device || row.get::<String, _>("public_key") != public {
        return Err(ApiError::invalid());
    }
    crypto::verify(
        public,
        &row.get::<String, _>("signing_input"),
        input::string(body, "proof")?,
    )?;
    let old = sqlx::query("SELECT account_id,revoked,device_code FROM devices WHERE device_id=?")
        .bind(device)
        .fetch_optional(&mut *db)
        .await?;
    if old
        .as_ref()
        .is_some_and(|r| r.get::<String, _>("account_id") != p.account)
    {
        return Err(ApiError::new(409, "DEVICE_ID_CONFLICT"));
    }
    let active = old
        .as_ref()
        .is_some_and(|r| r.get::<i64, _>("revoked") == 0);
    let count: i64 =
        sqlx::query_scalar("SELECT count(*) FROM devices WHERE account_id=? AND revoked=0")
            .bind(&p.account)
            .fetch_one(&mut *db)
            .await?;
    let total: i64 = sqlx::query_scalar("SELECT count(*) FROM devices WHERE account_id=?")
        .bind(&p.account)
        .fetch_one(&mut *db)
        .await?;
    if (!active && count >= 10) || (old.is_none() && total >= 100) {
        return Err(ApiError::quota());
    }
    if old.is_some() {
        store::revoke_device_sessions(db, device, now).await?;
    }
    let code = old
        .as_ref()
        .map(|r| r.get::<String, _>("device_code"))
        .unwrap_or(crypto::device_code()?);
    let pairing_password = crypto::pairing_password()?;
    let pairing_hash = crypto::hash_password(pairing_password.clone()).await?;
    sqlx::query("INSERT INTO devices(device_id,device_code,pairing_hash,account_id,public_key,display_name,platform,created_at,lease_expires_at) VALUES (?,?,?,?,?,?,?,?,?) ON CONFLICT(device_id) DO UPDATE SET pairing_hash=excluded.pairing_hash,revoked=0,display_name=excluded.display_name,platform=excluded.platform,lease_expires_at=excluded.lease_expires_at,listening_until=0,polling_until=0")
        .bind(device).bind(code).bind(pairing_hash).bind(&p.account).bind(public).bind(name).bind(platform).bind(now).bind(now).execute(&mut *db).await?;
    sqlx::query("UPDATE challenges SET consumed=1 WHERE challenge_id=?")
        .bind(challenge)
        .execute(&mut *db)
        .await?;
    let token = crypto::token("d1_")?;
    sqlx::query("INSERT INTO tokens VALUES (?,?,?,?)")
        .bind(crypto::digest(token.as_bytes()))
        .bind(&p.account)
        .bind(device)
        .bind(now + 2592000)
        .execute(&mut *db)
        .await?;
    Ok((
        if old.is_some() { 200 } else { 201 },
        json!({"device":snapshot(&owned(db,p,device,false).await?,now)? ,"device_token":token,"pairing_password":pairing_password,"expires_at":now+2592000}),
    ))
}
pub async fn list(
    db: &mut SqliteConnection,
    p: &Principal,
    page: &Page,
    key: &[u8],
    now: i64,
) -> ApiResult<Value> {
    let cursor = cursor::decode(key, p, "devices", page.cursor.as_deref(), now)?;
    let (time, id) = cursor
        .map(|c| (c.time, c.position))
        .unwrap_or((0, String::new()));
    let rows=sqlx::query("SELECT * FROM devices WHERE account_id=? AND revoked=0 AND (created_at>? OR (created_at=? AND device_id>?)) ORDER BY created_at,device_id LIMIT ?")
        .bind(&p.account).bind(time).bind(time).bind(id).bind(page.limit+1).fetch_all(db).await?;
    let items: Vec<Value> = rows
        .iter()
        .take(page.limit as usize)
        .map(|r| snapshot(r, now))
        .collect::<ApiResult<_>>()?;
    let mut result = json!({"items":items});
    if rows.len() > page.limit as usize {
        let row = &rows[page.limit as usize - 1];
        result["next_cursor"] = json!(cursor::encode(
            key,
            p,
            "devices",
            row.get("device_id"),
            row.get("created_at"),
            now
        )?);
    }
    Ok(result)
}
pub async fn update(
    db: &mut SqliteConnection,
    p: &Principal,
    id: &str,
    body: &Value,
    now: i64,
) -> ApiResult<Value> {
    p.account_only()?;
    owned(db, p, id, false).await?;
    input::fields(body, &["display_name"], &["pairing_password"])?;
    let name = input::display(body)?;
    if body.get("pairing_password").is_some() {
        let password = input::pairing_password(body)?;
        let hash = crypto::hash_password(password).await?;
        sqlx::query("UPDATE devices SET display_name=?,pairing_hash=? WHERE device_id=?")
            .bind(name)
            .bind(hash)
            .bind(id)
            .execute(&mut *db)
            .await?;
    } else {
        sqlx::query("UPDATE devices SET display_name=? WHERE device_id=?")
            .bind(name)
            .bind(id)
            .execute(&mut *db)
            .await?;
    }
    snapshot(&owned(db, p, id, false).await?, now)
}
pub async fn revoke(db: &mut SqliteConnection, p: &Principal, id: &str, now: i64) -> ApiResult<()> {
    p.account_only()?;
    owned(db, p, id, true).await?;
    store::revoke_device_sessions(db, id, now).await?;
    sqlx::query("UPDATE devices SET revoked=1 WHERE device_id=?")
        .bind(id)
        .execute(db)
        .await?;
    Ok(())
}
pub async fn lease(
    db: &mut SqliteConnection,
    p: &Principal,
    id: &str,
    body: &Value,
    now: i64,
) -> ApiResult<Value> {
    if p.device_only()? != id {
        return Err(ApiError::missing());
    }
    let row = owned(db, p, id, false).await?;
    input::fields(body, &["accepting_sessions"], &["listen_window_seconds"])?;
    let accepting = body["accepting_sessions"]
        .as_bool()
        .ok_or_else(ApiError::invalid)?;
    let listening = if accepting {
        let window = input::number(body, "listen_window_seconds", 1, 120)?;
        let old = row.get::<i64, _>("listening_until");
        if old > now { old } else { now + window }
    } else {
        if body.get("listen_window_seconds").is_some() {
            return Err(ApiError::invalid());
        }
        0
    };
    sqlx::query("UPDATE devices SET lease_expires_at=?,listening_until=?,polling_until=max(polling_until,?) WHERE device_id=?").bind(now+90).bind(listening).bind(listening).bind(id).execute(db).await?;
    let mut value = json!({"lease_expires_at":now+90,"heartbeat_after_seconds":30});
    if listening > now {
        value["listening_until"] = json!(listening);
    }
    Ok(value)
}
