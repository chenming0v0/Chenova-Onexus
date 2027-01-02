// SPDX-License-Identifier: AGPL-3.0-only
use super::{auth::Principal, input, snapshot};
use crate::{
    crypto,
    error::{ApiError, ApiResult},
    store,
};
use serde_json::{Value, json};
use sqlx::{Row, SqliteConnection};

fn body_hash(body: &Value) -> String {
    crypto::digest(body.to_string().as_bytes())
}
async fn retry(
    db: &mut SqliteConnection,
    p: &Principal,
    path: &str,
    key: &str,
    body: &Value,
    now: i64,
) -> ApiResult<Option<Value>> {
    input::identifier(key, 32)?;
    let record=sqlx::query("SELECT body_hash,session_id FROM idempotency WHERE subject=? AND path=? AND key=? AND expires_at>?")
        .bind(p.device_only()?).bind(path).bind(key).bind(now).fetch_optional(&mut *db).await?;
    let Some(record) = record else {
        return Ok(None);
    };
    if record.get::<String, _>("body_hash") != body_hash(body) {
        return Err(ApiError::new(409, "IDEMPOTENCY_CONFLICT"));
    }
    let id: String = record.get("session_id");
    let row = match snapshot::visible(db, p, &id).await {
        Ok(row) => row,
        Err(e) if e.status == 404 => return Err(ApiError::new(410, "SESSION_EXPIRED")),
        Err(e) => return Err(e),
    };
    if !path.ends_with("/close") {
        snapshot::live(&row, now)?;
    }
    Ok(Some(snapshot::snapshot(db, &row, now).await?))
}
async fn remember(
    db: &mut SqliteConnection,
    p: &Principal,
    path: &str,
    key: &str,
    body: &Value,
    id: &str,
    now: i64,
) -> ApiResult<()> {
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM idempotency WHERE subject=?")
        .bind(p.device_only()?)
        .fetch_one(&mut *db)
        .await?;
    let account_count: i64 = sqlx::query_scalar("SELECT count(*) FROM idempotency i JOIN devices d ON d.device_id=i.subject WHERE d.account_id=?")
        .bind(&p.account)
        .fetch_one(&mut *db)
        .await?;
    if count >= 600 || account_count >= 6000 {
        return Err(ApiError::quota());
    }
    sqlx::query("INSERT INTO idempotency VALUES (?,?,?,?,?,?)")
        .bind(p.device_only()?)
        .bind(path)
        .bind(key)
        .bind(body_hash(body))
        .bind(id)
        .bind(now + 600)
        .execute(db)
        .await?;
    Ok(())
}
pub async fn create(
    db: &mut SqliteConnection,
    p: &Principal,
    body: &Value,
    key: &str,
    now: i64,
) -> ApiResult<Value> {
    let device = p.device_only()?;
    input::fields(
        body,
        &["wire_version", "requested_grant"],
        &[
            "target_device_id",
            "target_username",
            "target_assist_id",
            "target_device_code",
            "route_kind",
            "route_audience",
            "route_client_key",
        ],
    )?;
    let by_id = body.get("target_device_id").is_some();
    let targets = ["target_username", "target_assist_id", "target_device_id"]
        .iter()
        .filter(|name| body.get(**name).is_some())
        .count();
    if targets != 1 || by_id == body.get("target_device_code").is_some() {
        return Err(ApiError::invalid());
    }
    let route_kind = if body.get("route_kind").is_some() {
        if by_id {
            return Err(ApiError::invalid());
        }
        Some(input::choice(
            body,
            "route_kind",
            &["sponsored", "tailcat"],
        )?)
    } else {
        None
    };
    let audience = body
        .get("route_audience")
        .map(|_| input::string(body, "route_audience"))
        .transpose()?;
    let client_key = body
        .get("route_client_key")
        .map(|_| input::string(body, "route_client_key"))
        .transpose()?;
    if (route_kind == Some("sponsored")) != audience.is_some()
        || (route_kind == Some("tailcat")) != client_key.is_some()
    {
        return Err(ApiError::invalid());
    }
    if let Some(aud) = audience {
        input::identifier(aud, 32)?;
    }
    if let Some(key) = client_key {
        input::identifier(
            key.strip_prefix("nodekey:").ok_or_else(ApiError::invalid)?,
            64,
        )?;
    }
    if let Some(previous) = retry(db, p, "POST /v0/sessions", key, body, now).await? {
        return Ok(previous);
    }
    let (target_row, challenge) = if by_id {
        let id = input::string(body, "target_device_id")?;
        input::identifier(id, 64)?;
        let target =
            sqlx::query("SELECT * FROM devices WHERE device_id=? AND account_id=? AND revoked=0")
                .bind(id)
                .bind(&p.account)
                .fetch_optional(&mut *db)
                .await?
                .ok_or_else(ApiError::missing)?;
        (target, None)
    } else {
        if input::string(body, "requested_grant")? != "media_session" {
            return Err(ApiError::invalid());
        }
        let (target, challenge) = super::assist::redeem(db, body, now).await?;
        if target.get::<String, _>("account_id") == p.account {
            return Err(ApiError::invalid());
        }
        (target, Some(challenge))
    };
    let target: String = target_row.get("device_id");
    let target_ref = target.as_str();
    if device == target_ref {
        return Err(ApiError::invalid());
    }
    if input::string(body, "wire_version")? != "ornova/0.2" {
        return Err(ApiError::new(422, "UNSUPPORTED_PROTOCOL"));
    }
    let grant = input::choice(
        body,
        "requested_grant",
        &["diagnostic_echo", "media_session"],
    )?;
    if target_row.get::<i64, _>("revoked") != 0
        || target_row.get::<i64, _>("lease_expires_at") <= now
        || target_row.get::<i64, _>("listening_until") <= now
    {
        return Err(ApiError::new(409, "DEVICE_OFFLINE"));
    }
    let total: i64 = sqlx::query_scalar("SELECT count(*) FROM sessions WHERE account_id=?")
        .bind(&p.account)
        .fetch_one(&mut *db)
        .await?;
    if total >= 2000 {
        return Err(ApiError::quota());
    }
    let context = crypto::id()?;
    let admission = crypto::token("")?;
    for peer in [device, target_ref] {
        let pending: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM sessions WHERE (initiator=? OR target=?) AND state='pending'",
        )
        .bind(peer)
        .bind(peer)
        .fetch_one(&mut *db)
        .await?;
        let total: i64 =
            sqlx::query_scalar("SELECT count(*) FROM sessions WHERE initiator=? OR target=?")
                .bind(peer)
                .bind(peer)
                .fetch_one(&mut *db)
                .await?;
        if pending >= 10 || total >= 400 {
            return Err(ApiError::quota());
        }
    }
    let id = crypto::id()?;
    sqlx::query("INSERT INTO sessions(session_id,assisted,account_id,initiator,target,requested_grant,state,revision,created_at,expires_at,context_id,admission_secret,admission_expires_at,assist_challenge_id,route_kind,route_audience,route_client_key) VALUES (?,?,?,?,?,?,'accepted',1,?,?,?,?,?,?,?,?,?)")
        .bind(&id).bind(challenge.is_some()).bind(&p.account).bind(device).bind(&target).bind(grant).bind(now).bind(now+120).bind(context).bind(admission).bind(now+60).bind(challenge).bind(route_kind).bind(audience).bind(client_key).execute(&mut *db).await?;
    super::media_lease::initialize(db, &id, grant, now).await?;
    sqlx::query("UPDATE devices SET polling_until=max(polling_until,?) WHERE device_id IN(?,?)")
        .bind(now + 120)
        .bind(device)
        .bind(target_ref)
        .execute(&mut *db)
        .await?;
    store::event(db, target_ref, &id, 1, "session_accepted", now).await?;
    store::event(db, device, &id, 1, "session_accepted", now).await?;
    remember(db, p, "POST /v0/sessions", key, body, &id, now).await?;
    let row = snapshot::visible(db, p, &id).await?;
    snapshot::snapshot(db, &row, now).await
}
pub async fn decide(
    db: &mut SqliteConnection,
    p: &Principal,
    id: &str,
    action: &str,
    body: &Value,
    key: &str,
    now: i64,
) -> ApiResult<Value> {
    let device = p.device_only()?;
    if action == "close" {
        input::fields(body, &["reason"], &[])?;
        input::choice(
            body,
            "reason",
            &["user_cancelled", "connect_failed", "coordination_complete"],
        )?;
    } else {
        let optional: &[&str] = if action == "accept" {
            &["expected_grant"]
        } else {
            &[]
        };
        input::fields(body, &["expected_revision"], optional)?;
        input::number(body, "expected_revision", 1, 2147483647)?;
        if body.get("expected_grant").is_some() {
            input::choice(
                body,
                "expected_grant",
                &["diagnostic_echo", "media_session"],
            )?;
        }
    }
    let path = format!("POST /v0/sessions/{id}/{action}");
    if let Some(value) = retry(db, p, &path, key, body, now).await? {
        return Ok(value);
    }
    let row = snapshot::visible(db, p, id).await?;
    if action != "close" && row.get::<String, _>("target") != device {
        return Err(ApiError::forbidden());
    }
    if action == "accept" && row.get::<String, _>("state") == "accepted" {
        snapshot::live(&row, now)?;
        if row.get::<i64, _>("revision") != input::number(body, "expected_revision", 1, 2147483647)?
            || body
                .get("expected_grant")
                .and_then(Value::as_str)
                .is_some_and(|grant| row.get::<String, _>("requested_grant") != grant)
        {
            return Err(ApiError::conflict());
        }
        remember(db, p, &path, key, body, id, now).await?;
        return snapshot::snapshot(db, &row, now).await;
    }
    if action == "close" {
        store::terminate(db, id, "closed", Some(input::string(body, "reason")?), now).await?;
    } else {
        snapshot::live(&row, now)?;
        if row.get::<String, _>("state") != "pending"
            || row.get::<i64, _>("revision")
                != input::number(body, "expected_revision", 1, 2147483647)?
        {
            return Err(ApiError::conflict());
        }
        if action == "reject" {
            store::terminate(db, id, "rejected", None, now).await?;
        } else {
            // 旧客户端省略确认字段时只能批准诊断，媒体必须显式同意。
            let expected_grant = body["expected_grant"].as_str().unwrap_or("diagnostic_echo");
            if row.get::<String, _>("requested_grant") != expected_grant {
                return Err(ApiError::conflict());
            }
            let revision = row.get::<i64, _>("revision") + 1;
            sqlx::query("UPDATE sessions SET state='accepted',revision=?,expires_at=?,context_id=?,admission_secret=?,admission_expires_at=? WHERE session_id=?")
                .bind(revision).bind(now+120).bind(crypto::id()?).bind(crypto::token("")?).bind(now+60).bind(id).execute(&mut *db).await?;
            super::media_lease::initialize(db, id, expected_grant, now).await?;
            for peer in [
                row.get::<String, _>("initiator"),
                row.get::<String, _>("target"),
            ] {
                sqlx::query(
                    "UPDATE devices SET polling_until=max(polling_until,?) WHERE device_id=?",
                )
                .bind(now + 120)
                .bind(&peer)
                .execute(&mut *db)
                .await?;
                store::event(db, &peer, id, revision, "session_accepted", now).await?;
            }
        }
    }
    remember(db, p, &path, key, body, id, now).await?;
    let row = snapshot::visible(db, p, id).await?;
    snapshot::snapshot(db, &row, now).await
}
pub async fn publish(
    db: &mut SqliteConnection,
    p: &Principal,
    id: &str,
    body: &Value,
    now: i64,
) -> ApiResult<Value> {
    let device = p.device_only()?;
    let row = snapshot::visible(db, p, id).await?;
    snapshot::live(&row, now)?;
    if row.get::<String, _>("state") != "accepted" {
        return Err(ApiError::conflict());
    }
    let coordination: i64 = row
        .get::<Option<i64>, _>("coordination_expires_at")
        .unwrap_or(row.get("expires_at"));
    if coordination <= now {
        return Err(ApiError::new(410, "SESSION_EXPIRED"));
    }
    input::fields(
        body,
        &["candidate_generation", "candidates", "transport_identity"],
        &[],
    )?;
    input::transport_identity(&body["transport_identity"], device)?;
    let generation = input::number(body, "candidate_generation", 1, 2147483647)?;
    let candidates = body["candidates"]
        .as_array()
        .ok_or_else(ApiError::invalid)?;
    if candidates.len() > 8 {
        return Err(ApiError::invalid());
    }
    // 同代重试先比较正文；候选过期不导致已成功发布的相同正文失去幂等性。
    let old=sqlx::query("SELECT generation,body_hash,session_revision FROM candidates WHERE session_id=? AND device_id=?").bind(id).bind(device).fetch_optional(&mut *db).await?;
    if let Some(old) = old {
        let previous = old.get::<i64, _>("generation");
        if generation < previous
            || (generation == previous && old.get::<String, _>("body_hash") != body_hash(body))
        {
            return Err(ApiError::conflict());
        }
        if generation == previous {
            return Ok(
                json!({"session_id":id,"candidate_generation":generation,"session_revision":old.get::<i64,_>("session_revision")}),
            );
        }
    }
    for candidate in candidates {
        input::fields(
            candidate,
            &["kind", "transport", "address", "port", "expires_at"],
            &[],
        )?;
        let kind = input::choice(candidate, "kind", &["host", "srflx", "relay"])?;
        input::choice(candidate, "transport", &["udp"])?;
        let address = input::string(candidate, "address")?;
        if address.len() > 45 {
            return Err(ApiError::invalid());
        }
        let address = address
            .parse::<std::net::IpAddr>()
            .map_err(|_| ApiError::invalid())?;
        if kind == "relay"
            && !matches!(address, std::net::IpAddr::V4(ip) if super::super::relay::policy::public_v4(ip))
        {
            return Err(ApiError::invalid());
        }
        input::number(candidate, "port", 1, 65535)?;
        input::number(
            candidate,
            "expires_at",
            now + 1,
            (now + 60).min(row.get("expires_at")).min(coordination),
        )?;
    }
    store::rate(db, &format!("publish_candidates:{device}"), 1, 2, now).await?;
    let revision = row.get::<i64, _>("revision") + 1;
    sqlx::query("INSERT INTO candidates(session_id,device_id,generation,body_hash,candidates_json,session_revision,transport_identity_json) VALUES (?,?,?,?,?,?,?) ON CONFLICT(session_id,device_id) DO UPDATE SET generation=excluded.generation,body_hash=excluded.body_hash,candidates_json=excluded.candidates_json,session_revision=excluded.session_revision,transport_identity_json=excluded.transport_identity_json")
        .bind(id).bind(device).bind(generation).bind(body_hash(body)).bind(body["candidates"].to_string()).bind(revision).bind(body["transport_identity"].to_string()).execute(&mut *db).await?;
    sqlx::query("UPDATE sessions SET revision=? WHERE session_id=?")
        .bind(revision)
        .bind(id)
        .execute(&mut *db)
        .await?;
    let peer = if row.get::<String, _>("initiator") == device {
        row.get::<String, _>("target")
    } else {
        row.get::<String, _>("initiator")
    };
    store::event(db, &peer, id, revision, "candidates_updated", now).await?;
    Ok(json!({"session_id":id,"candidate_generation":generation,"session_revision":revision}))
}

#[cfg(test)]
#[path = "session_authorization_tests.rs"]
mod authorization_tests;
