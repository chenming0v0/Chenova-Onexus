// SPDX-License-Identifier: AGPL-3.0-only
use super::{auth::Principal, input};
use crate::{
    config::Config,
    crypto,
    error::{ApiError, ApiResult},
    relay::Runtime,
};
use serde_json::{Value, json};
use sqlx::{Row, SqliteConnection};
use std::sync::Arc;

// 这里授权的是线路运营者的资源。控制目标的权力始终由主服务签发并在设备端核验。
pub(super) async fn sponsor(
    db: &mut SqliteConnection,
    config: &Config,
    p: &Principal,
    body: &Value,
    now: i64,
) -> ApiResult<Value> {
    input::fields(body, &["permit"], &[])?;
    let sponsor = p.device_only()?;
    let (claims, issuer) = super::route_permit::verify(db, &body["permit"], sponsor, now).await?;
    let session = &claims.session_id;
    let public = &claims.guest_key;
    let guest = crypto::device_id(&crypto::public_key(public)?);
    if sponsor == guest {
        return Err(ApiError::invalid());
    }
    if !config.relay.as_ref().is_some_and(|r| r.enabled) {
        return Err(ApiError::new(422, "RELAY_UNAVAILABLE"));
    }
    let exists=sqlx::query("SELECT route_id,guest_id,sponsor_token,issuer,expires_at,closed FROM sponsored_routes WHERE sponsor=? AND session_id=?").bind(sponsor).bind(session).fetch_optional(&mut *db).await?;
    if let Some(row) = exists {
        if row.get::<bool, _>("closed")
            || row.get::<String, _>("issuer") != issuer
            || row.get::<String, _>("guest_id") != guest
            || row.get::<String, _>("sponsor_token") != p.token_hash
            || row.get::<i64, _>("expires_at") <= now
        {
            return Err(ApiError::conflict());
        }
        return Ok(
            json!({"route_id":row.get::<String,_>("route_id"),"expires_at":row.get::<i64,_>("expires_at")}),
        );
    }
    let count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM sponsored_routes WHERE sponsor=? AND closed=0 AND expires_at>?",
    )
    .bind(sponsor)
    .bind(now)
    .fetch_one(&mut *db)
    .await?;
    if count >= 10 {
        return Err(ApiError::quota());
    }
    let route = crypto::id()?;
    sqlx::query("INSERT INTO sponsored_routes(route_id,session_id,sponsor,sponsor_token,guest_id,guest_key,issuer,sponsor_nonce,guest_nonce,expires_at) VALUES(?,?,?,?,?,?,?,?,?,?)")
        .bind(&route).bind(session).bind(sponsor).bind(&p.token_hash).bind(guest).bind(public).bind(issuer).bind(crypto::token("")?).bind(crypto::token("")?).bind(claims.expires_at).execute(db).await?;
    Ok(json!({"route_id":route,"expires_at":claims.expires_at}))
}

pub(super) async fn manage(
    db: &mut SqliteConnection,
    p: &Principal,
    id: &str,
    body: &Value,
    now: i64,
    close: bool,
) -> ApiResult<Value> {
    let device = p.device_only()?;
    input::identifier(id, 32)?;
    let changed = if close {
        sqlx::query(
            "UPDATE sponsored_routes SET closed=1, expires_at=max(expires_at,?) WHERE route_id=? AND sponsor=? AND sponsor_token=?",
        )
        .bind(now+150)
        .bind(id)
        .bind(device)
        .bind(&p.token_hash)
        .execute(db)
        .await?
        .rows_affected()
    } else {
        input::fields(body, &["permit"], &[])?;
        let (claims, issuer) =
            super::route_permit::verify(db, &body["permit"], device, now).await?;
        sqlx::query("UPDATE sponsored_routes SET expires_at=max(expires_at,?) WHERE route_id=? AND sponsor=? AND sponsor_token=? AND closed=0 AND expires_at>? AND issuer=? AND session_id=? AND guest_key=?").bind(claims.expires_at).bind(id).bind(device).bind(&p.token_hash).bind(now).bind(issuer).bind(claims.session_id).bind(claims.guest_key).execute(db).await?.rows_affected()
    };
    if changed != 1 {
        return Err(ApiError::missing());
    }
    Ok(json!({"active":!close}))
}

pub(super) async fn guest(
    db: &mut SqliteConnection,
    config: &Config,
    runtime: Option<&Arc<Runtime>>,
    id: &str,
    body: &Value,
    now: i64,
    redeem: bool,
) -> ApiResult<Value> {
    input::identifier(id, 32)?;
    let row=sqlx::query("SELECT r.*,d.account_id AS account_id,d.public_key AS sponsor_key FROM sponsored_routes r JOIN devices d ON d.device_id=r.sponsor AND d.revoked=0 JOIN accounts a ON a.account_id=d.account_id AND a.active=1 JOIN tokens t ON t.hash=r.sponsor_token AND t.device_id=d.device_id AND t.account_id=d.account_id WHERE r.route_id=? AND r.closed=0 AND r.expires_at>? AND t.expires_at>?").bind(id).bind(now).bind(now).fetch_optional(&mut *db).await?.ok_or_else(ApiError::missing)?;
    let session: String = row.get("session_id");
    let sponsor: String = row.get("sponsor");
    let guest: String = row.get("guest_id");
    let device = input::string(body, "device_id")?;
    let role = if device == sponsor {
        "sponsor_nonce"
    } else if device == guest {
        "guest_nonce"
    } else {
        return Err(ApiError::missing());
    };
    let nonce: String = row.get(role);
    let until: i64 = row.get("expires_at");
    if !redeem {
        input::fields(body, &["device_id"], &[])?;
        return Ok(
            json!({"route_id":id,"session_id":session,"sponsor":sponsor,"guest":guest,"nonce":nonce,"expires_at":until}),
        );
    }
    input::fields(body, &["device_id", "nonce", "proof"], &[])?;
    let key = if device == sponsor {
        row.get::<String, _>("sponsor_key")
    } else {
        row.get::<String, _>("guest_key")
    };
    if input::string(body, "nonce")? != nonce {
        return Err(ApiError::conflict());
    }
    let challenge = format!(
        "ornova/sponsored-turn/v1\0{}\0{id}\0{session}\0{device}\0{nonce}",
        config.https_origin
    );
    crypto::verify(
        &key,
        &crypto::b64(challenge.as_bytes()),
        input::string(body, "proof")?,
    )?;
    // 两个参与端各有独立挑战，重签后旧证明无法再次领取凭据。
    let runtime = runtime.ok_or_else(|| ApiError::new(422, "RELAY_UNAVAILABLE"))?;
    let response = runtime.issue_route(
        id,
        &session,
        &row.get::<String, _>("account_id"),
        device,
        &row.get::<String, _>("sponsor_token"),
        until,
        now,
    )?;
    sqlx::query(if device == sponsor {
        "UPDATE sponsored_routes SET sponsor_nonce=? WHERE route_id=?"
    } else {
        "UPDATE sponsored_routes SET guest_nonce=? WHERE route_id=?"
    })
    .bind(crypto::token("")?)
    .bind(id)
    .execute(db)
    .await?;
    Ok(json!({"credentials":response,"configuration":crate::relay::configuration(config)}))
}
