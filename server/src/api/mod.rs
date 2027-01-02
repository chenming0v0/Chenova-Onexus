// SPDX-License-Identifier: AGPL-3.0-only
mod account_sessions;
mod assist;
mod auth;
mod cursor;
mod devices;
mod input;
mod mailbox;
mod media_lease;
mod meta;
mod punch;
mod qr_login;
mod relay;
mod route_permit;
mod route_service;
mod route_signal;
mod sessions;
mod snapshot;

use crate::{
    VERSION,
    config::Config,
    crypto,
    error::{ApiError, ApiResult},
    store,
};
use axum::{
    Router,
    body::to_bytes,
    extract::{ConnectInfo, Request, State},
    http::{HeaderMap, HeaderValue, StatusCode},
    response::{IntoResponse, Response},
};
use serde_json::{Value, json};
use sqlx::{SqliteConnection, SqlitePool};
use std::{
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::Duration,
};
use tokio::sync::Semaphore;

pub const OPERATIONS: &[(&str, &str, &str)] = &[
    ("POST", "/v0/sponsored_routes", "sponsor_route"),
    (
        "PUT",
        "/v0/sponsored_routes/{route_id}",
        "renew_sponsored_route",
    ),
    (
        "DELETE",
        "/v0/sponsored_routes/{route_id}",
        "close_sponsored_route",
    ),
    (
        "POST",
        "/v0/sponsored_routes/{route_id}/challenge",
        "get_route_challenge",
    ),
    (
        "POST",
        "/v0/sponsored_routes/{route_id}/credentials",
        "redeem_route_credentials",
    ),
    ("PUT", "/v0/sessions/{session_id}/route", "publish_route"),
    (
        "POST",
        "/v0/sessions/{session_id}/fallback",
        "fallback_route",
    ),
    ("GET", "/v0/relay/config", "get_relay_config"),
    ("GET", "/v0/relay/registry", "get_relay_registry"),
    (
        "PUT",
        "/v0/sessions/{session_id}/relay",
        "get_relay_credentials",
    ),
    (
        "DELETE",
        "/v0/sessions/{session_id}/relay",
        "revoke_relay_credentials",
    ),
    ("GET", "/v0/health", "get_health"),
    ("GET", "/v0/capabilities", "get_capabilities"),
    ("POST", "/v0/auth/register", "register_account"),
    ("POST", "/v0/auth/login", "login"),
    ("POST", "/v0/auth/refresh", "refresh_account_session"),
    ("POST", "/v0/auth/revoke", "revoke_account_refresh"),
    ("POST", "/v0/auth/qr_login", "create_qr_login"),
    ("GET", "/v0/auth/qr_login/{request_id}", "preview_qr_login"),
    (
        "POST",
        "/v0/auth/qr_login/{request_id}/approve",
        "approve_qr_login",
    ),
    (
        "POST",
        "/v0/auth/qr_login/{request_id}/poll",
        "poll_qr_login",
    ),
    (
        "POST",
        "/v0/auth/qr_login/{request_id}/cancel",
        "cancel_qr_login",
    ),
    ("POST", "/v0/auth/logout", "logout"),
    ("GET", "/v0/account", "get_account"),
    ("POST", "/v0/device_challenges", "create_device_challenge"),
    ("POST", "/v0/devices", "register_device"),
    ("GET", "/v0/devices", "list_devices"),
    ("GET", "/v0/devices/{device_id}", "get_device"),
    ("PATCH", "/v0/devices/{device_id}", "update_device"),
    ("DELETE", "/v0/devices/{device_id}", "revoke_device"),
    ("PUT", "/v0/devices/{device_id}/lease", "renew_device_lease"),
    (
        "POST",
        "/v0/devices/{device_id}/assist_code",
        "issue_assist_code",
    ),
    ("GET", "/v0/mailbox", "poll_mailbox"),
    ("POST", "/v0/sessions", "create_session"),
    ("GET", "/v0/sessions", "list_sessions"),
    ("GET", "/v0/sessions/{session_id}", "get_session"),
    ("POST", "/v0/sessions/{session_id}/accept", "accept_session"),
    ("POST", "/v0/sessions/{session_id}/reject", "reject_session"),
    (
        "PUT",
        "/v0/sessions/{session_id}/candidates",
        "publish_candidates",
    ),
    (
        "POST",
        "/v0/sessions/{session_id}/punch_grants",
        "issue_punch_grant",
    ),
    ("POST", "/v0/sessions/{session_id}/close", "close_session"),
    (
        "PUT",
        "/v0/sessions/{session_id}/lease",
        "renew_session_lease",
    ),
    (
        "DELETE",
        "/v0/sessions/{session_id}/lease",
        "revoke_session_lease",
    ),
];
#[derive(Clone)]
pub struct App {
    pub pool: SqlitePool,
    pub persistence: Option<Arc<crate::d1::Persistence>>,
    pub config: Arc<Config>,
    pub requests: Arc<Semaphore>,
    pub relay: Option<Arc<crate::relay::Runtime>>,
}
pub fn router(
    pool: SqlitePool,
    config: Config,
    relay: Option<Arc<crate::relay::Runtime>>,
) -> Router {
    router_with_persistence(pool, config, relay, None)
}
pub fn router_with_persistence(
    pool: SqlitePool,
    config: Config,
    relay: Option<Arc<crate::relay::Runtime>>,
    persistence: Option<Arc<crate::d1::Persistence>>,
) -> Router {
    Router::new().fallback(handle).with_state(App {
        persistence,
        pool,
        relay,
        config: Arc::new(config),
        requests: Arc::new(Semaphore::new(64)),
    })
}
fn resolve(method: &str, path: &str) -> ApiResult<(&'static str, String)> {
    let parts: Vec<&str> = path.split('/').collect();
    for &(verb, pattern, operation) in OPERATIONS {
        if method != verb {
            continue;
        }
        let template: Vec<&str> = pattern.split('/').collect();
        if parts.len() != template.len() {
            continue;
        }
        let mut object = String::new();
        if template.iter().zip(&parts).all(|(a, b)| {
            if a.starts_with('{') {
                object = (*b).to_owned();
                !b.is_empty()
            } else {
                a == b
            }
        }) {
            return Ok((operation, object));
        }
    }
    Err(ApiError::missing())
}
pub struct Page {
    pub cursor: Option<String>,
    pub limit: i64,
}
impl Page {
    fn parse(query: Option<&str>, operation: &str) -> ApiResult<Self> {
        let mut page = Self {
            cursor: None,
            limit: 20,
        };
        let mut limit_seen = false;
        for (key, value) in url::form_urlencoded::parse(query.unwrap_or("").as_bytes()) {
            if !["list_devices", "list_sessions", "poll_mailbox"].contains(&operation) {
                return Err(ApiError::invalid());
            }
            match key.as_ref() {
                "cursor" if page.cursor.is_none() => page.cursor = Some(value.into_owned()),
                "limit" if !limit_seen => {
                    page.limit = value.parse().map_err(|_| ApiError::invalid())?;
                    limit_seen = true;
                }
                _ => return Err(ApiError::invalid()),
            }
        }
        if !(1..=50).contains(&page.limit) {
            return Err(ApiError::invalid());
        }
        Ok(page)
    }
}
fn success(status: u16, value: Value) -> Response {
    if status == 204 {
        StatusCode::NO_CONTENT.into_response()
    } else {
        (
            StatusCode::from_u16(status).unwrap(),
            [("content-type", "application/json")],
            value.to_string(),
        )
            .into_response()
    }
}
fn decorate(mut response: Response, id: &str, cors: Option<&str>) -> Response {
    let headers = response.headers_mut();
    headers.insert("cache-control", HeaderValue::from_static("no-store"));
    headers.insert("x-request-id", HeaderValue::from_str(id).unwrap());
    headers.insert(
        "x-content-type-options",
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        "strict-transport-security",
        HeaderValue::from_static("max-age=31536000"),
    );
    headers.insert("content-security-policy",HeaderValue::from_static("default-src 'self'; connect-src 'self' https:; script-src 'self'; style-src 'self'; frame-ancestors 'none'; base-uri 'none'"));
    if let Some(origin) = cors {
        headers.insert(
            "access-control-allow-origin",
            HeaderValue::from_str(origin).unwrap(),
        );
        headers.insert("vary", HeaderValue::from_static("Origin"));
        headers.insert(
            "access-control-expose-headers",
            HeaderValue::from_static("X-Request-Id, Retry-After, WWW-Authenticate"),
        );
    }
    response
}
async fn handle(
    State(app): State<App>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    request: Request,
) -> Response {
    let id = match crypto::id() {
        Ok(id) => id,
        Err(_) => return StatusCode::SERVICE_UNAVAILABLE.into_response(),
    };
    let origin = request
        .headers()
        .get("origin")
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    if origin
        .as_ref()
        .is_some_and(|o| o != &app.config.https_origin && !app.config.allowed_origins.contains(o))
    {
        return decorate(ApiError::forbidden().response(&id), &id, None);
    }
    let cors = origin.as_deref();
    let permit = match app.requests.try_acquire() {
        Ok(p) => p,
        Err(_) => return decorate(ApiError::rate(2).response(&id), &id, cors),
    };
    let result = process(&app, peer, request).await;
    drop(permit);
    decorate(
        match result {
            Ok(r) => r,
            Err(e) => e.response(&id),
        },
        &id,
        cors,
    )
}
fn client_ip(trusted: &[IpAddr], peer: SocketAddr, headers: &HeaderMap) -> IpAddr {
    let peer_ip = peer.ip().to_canonical();
    let is_trusted = |ip: IpAddr| trusted.iter().any(|item| item.to_canonical() == ip);
    if !is_trusted(peer_ip) {
        return peer_ip;
    }
    'xff: for header in headers.get_all("x-forwarded-for").iter().rev() {
        let Ok(value) = header.to_str() else {
            break;
        };
        for item in value.rsplit(',') {
            let trimmed = item.trim();
            if trimmed.is_empty() {
                continue;
            }
            let Ok(ip) = trimmed.parse::<IpAddr>().map(|ip| ip.to_canonical()) else {
                break 'xff;
            };
            if !is_trusted(ip) {
                return ip;
            }
        }
    }
    if let Some(ip) = headers
        .get("x-real-ip")
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.trim().parse::<IpAddr>().ok())
        .map(|ip| ip.to_canonical())
    {
        return ip;
    }
    peer_ip
}

async fn process(app: &App, peer: SocketAddr, request: Request) -> ApiResult<Response> {
    let (parts, body) = request.into_parts();
    let path = parts.uri.path();
    let method = parts.method.as_str();
    if method == "OPTIONS" {
        let wanted = parts
            .headers
            .get("access-control-request-method")
            .and_then(|v| v.to_str().ok())
            .ok_or_else(ApiError::invalid)?;
        resolve(wanted, path)?;
        let mut response = StatusCode::NO_CONTENT.into_response();
        response.headers_mut().insert(
            "access-control-allow-methods",
            HeaderValue::from_static("GET, POST, PUT, PATCH, DELETE, OPTIONS"),
        );
        response.headers_mut().insert(
            "access-control-allow-headers",
            HeaderValue::from_static("Authorization, Content-Type, Idempotency-Key, Prefer"),
        );
        return Ok(response);
    }
    if method == "GET" && !path.starts_with("/v0") {
        return crate::web::serve(path).ok_or_else(ApiError::missing);
    }
    let (operation, object) = resolve(method, path)?;
    let page = Page::parse(parts.uri.query(), operation)?;
    if parts
        .headers
        .get("content-encoding")
        .is_some_and(|v| v.as_bytes() != b"identity")
    {
        return Err(ApiError::new(415, "UNSUPPORTED_MEDIA_TYPE"));
    }
    let needs_body = matches!(method, "POST" | "PUT" | "PATCH") && operation != "logout";
    if needs_body {
        let media = parts
            .headers
            .get("content-type")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_ascii_lowercase();
        let mut bits = media.split(';').map(str::trim);
        if bits.next() != Some("application/json") || bits.any(|s| s != "charset=utf-8") {
            return Err(ApiError::new(415, "UNSUPPORTED_MEDIA_TYPE"));
        }
    }
    let bytes = tokio::time::timeout(Duration::from_secs(10), to_bytes(body, 16384))
        .await
        .map_err(|_| ApiError::invalid())?
        .map_err(|_| ApiError::new(413, "PAYLOAD_TOO_LARGE"))?;
    let value = if needs_body {
        input::parse(&bytes)?
    } else {
        if !bytes.is_empty() {
            return Err(ApiError::invalid());
        }
        Value::Null
    };
    let client = client_ip(&app.config.trusted_proxies, peer, &parts.headers);
    let mut tx = app.pool.begin().await?;
    if app.persistence.as_ref().is_some_and(|p| !p.healthy()) {
        return Err(ApiError::new(503, "STORE_UNAVAILABLE"));
    }
    let now = crypto::now();
    store::maintain(&mut tx, now).await?;
    // 默认按 socket IP；仅受信代理转发头可替代。
    if let Err(error) = store::rate(&mut tx, &format!("ip:{client}"), 120, 60, now).await {
        crate::d1::commit(tx, app.persistence.as_deref()).await?;
        return Err(error);
    }
    let public = [
        "get_health",
        "get_capabilities",
        "get_relay_config",
        "get_relay_registry",
        "register_account",
        "login",
        "refresh_account_session",
        "revoke_account_refresh",
        "create_qr_login",
        "poll_qr_login",
        "cancel_qr_login",
        "get_route_challenge",
        "redeem_route_credentials",
    ]
    .contains(&operation);
    let principal = if public {
        None
    } else {
        match auth::authenticate(&mut tx, &parts.headers, now).await {
            Ok(p) => Some(p),
            Err(e) => {
                crate::d1::commit(tx, app.persistence.as_deref()).await?;
                return Err(e);
            }
        }
    };
    if let Err(error) = auth::limits(
        &mut tx,
        principal.as_ref(),
        &client.to_string(),
        operation,
        &value,
        now,
    )
    .await
    {
        crate::d1::commit(tx, app.persistence.as_deref()).await?;
        return Err(error);
    }
    // 失败业务回滚到保存点，保留限频计数和到期清理，避免错密码无限尝试。
    sqlx::query("SAVEPOINT business").execute(&mut *tx).await?;
    let result = dispatch(
        &mut tx,
        &app.config,
        app.relay.as_ref(),
        principal.as_ref(),
        operation,
        &object,
        &parts.headers,
        &value,
        &page,
        now,
    )
    .await;
    if result.is_err() {
        sqlx::query("ROLLBACK TO business")
            .execute(&mut *tx)
            .await?;
    }
    sqlx::query("RELEASE business").execute(&mut *tx).await?;
    crate::d1::commit(tx, app.persistence.as_deref()).await?;
    if let Some(relay) = &app.relay {
        relay.reconcile().await;
    }
    result.map(|(status, value)| success(status, value))
}
async fn dispatch(
    db: &mut SqliteConnection,
    config: &Config,
    relay_runtime: Option<&Arc<crate::relay::Runtime>>,
    p: Option<&auth::Principal>,
    op: &str,
    id: &str,
    headers: &HeaderMap,
    body: &Value,
    page: &Page,
    now: i64,
) -> ApiResult<(u16, Value)> {
    match op {
        "get_health" => {
            let _: i64 = sqlx::query_scalar("SELECT singleton FROM instance WHERE singleton=1")
                .fetch_one(db)
                .await?;
            return Ok((
                200,
                json!({"status":"ok","service_version":VERSION,"server_time":now}),
            ));
        }
        "get_relay_config" => return Ok((200, crate::relay::configuration(config))),
        "get_relay_registry" => return Ok((200, crate::relay::registry(config))),
        "get_capabilities" => return Ok((200, meta::capabilities(db, config, now).await?)),
        "get_route_challenge" | "redeem_route_credentials" => {
            return Ok((
                200,
                route_service::guest(
                    db,
                    config,
                    relay_runtime,
                    id,
                    body,
                    now,
                    op == "redeem_route_credentials",
                )
                .await?,
            ));
        }
        "create_qr_login" => return Ok((201, qr_login::create(db, body, now).await?)),
        "poll_qr_login" | "cancel_qr_login" => {
            return Ok((
                200,
                qr_login::claim(db, id, body, now, op == "cancel_qr_login").await?,
            ));
        }
        "register_account" => return Ok((201, auth::register(db, config, body, now).await?)),
        "login" => {
            return Ok((200, auth::login(db, body, now).await?));
        }
        "refresh_account_session" => {
            return Ok((200, account_sessions::renew(db, body, now).await?));
        }
        "revoke_account_refresh" => {
            account_sessions::revoke(db, body).await?;
            return Ok((204, Value::Null));
        }
        _ => {}
    }
    let p = p.ok_or_else(ApiError::unauthenticated)?;
    let key = || {
        headers
            .get("idempotency-key")
            .and_then(|v| v.to_str().ok())
            .ok_or_else(ApiError::invalid)
    };
    let cursor_key = if ["list_devices", "list_sessions", "poll_mailbox"].contains(&op) {
        let key: String = sqlx::query_scalar("SELECT cursor_key FROM instance WHERE singleton=1")
            .fetch_one(&mut *db)
            .await?;
        crypto::decode::<32>(&key)?
    } else {
        [0; 32]
    };
    let value = match op {
        "logout" => {
            account_sessions::logout(db, p).await?;
            return Ok((204, Value::Null));
        }
        "sponsor_route" => route_service::sponsor(db, config, p, body, now).await?,
        "renew_sponsored_route" | "close_sponsored_route" => {
            route_service::manage(db, p, id, body, now, op == "close_sponsored_route").await?
        }
        "publish_route" => route_signal::publish(db, p, id, body, now).await?,
        "fallback_route" => route_signal::fallback(db, p, id, body, now).await?,
        "preview_qr_login" | "approve_qr_login" => {
            qr_login::scan(db, p, id, body, now, op == "approve_qr_login").await?
        }
        "get_account" => {
            p.account_only()?;
            auth::account(db, &p.account).await?
        }
        "create_device_challenge" => {
            return Ok((201, devices::challenge(db, p, config, body, now).await?));
        }
        "register_device" => return devices::register(db, p, body, now).await,
        "list_devices" => devices::list(db, p, page, &cursor_key, now).await?,
        "get_device" => devices::snapshot(&devices::owned(db, p, id, false).await?, now)?,
        "update_device" => devices::update(db, p, id, body, now).await?,
        "revoke_device" => {
            devices::revoke(db, p, id, now).await?;
            return Ok((204, Value::Null));
        }
        "renew_device_lease" => devices::lease(db, p, id, body, now).await?,
        "issue_assist_code" => assist::issue(db, p, id, body, now).await?,
        "poll_mailbox" => mailbox::poll(db, p, page, &cursor_key, now).await?,
        "create_session" => return Ok((201, sessions::create(db, p, body, key()?, now).await?)),
        "list_sessions" => snapshot::list(db, p, page, &cursor_key, now).await?,
        "get_session" => {
            let row = snapshot::visible(db, p, id).await?;
            snapshot::snapshot(db, &row, now).await?
        }
        "accept_session" | "reject_session" | "close_session" => {
            sessions::decide(db, p, id, op.split('_').next().unwrap(), body, key()?, now).await?
        }
        "renew_session_lease" => media_lease::renew(db, p, id, body, now).await?,
        "revoke_session_lease" => media_lease::revoke(db, p, id, now).await?,
        "get_relay_credentials" => relay::credentials(db, relay_runtime, p, id, body, now).await?,
        "revoke_relay_credentials" => relay::revoke(db, relay_runtime, p, id).await?,
        "publish_candidates" => sessions::publish(db, p, id, body, now).await?,
        "issue_punch_grant" => punch::issue(db, config, p, id, body, now).await?,
        _ => return Err(ApiError::missing()),
    };
    Ok((200, value))
}

// 首次部署在本地持有私有配置目录的操作者创建账号；重试只核验原账号，绝不重置密码。
pub async fn bootstrap_account(
    config: &Config,
    username: &str,
    password: String,
) -> crate::DeployResult<()> {
    let lock = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(format!("{}.lock", config.database))?;
    lock.try_lock()
        .map_err(|_| "请先停止正在运行的服务，再设置首次账号")?;
    let pool = store::open(config).await?;
    let persistence = match &config.d1 {
        Some(d1) => Some(crate::d1::Persistence::start(&pool, d1, &config.invite_hashes).await?),
        None => None,
    };
    let mut tx = pool.begin().await?;
    let body = json!({"username":username,"password":password});
    let name = input::username(&body)?;
    let password = input::password(&body)?;
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM accounts")
        .fetch_one(&mut *tx)
        .await?;
    if count == 0 {
        let mut bootstrap = config.clone();
        bootstrap.registration_mode = "open".into();
        auth::register(&mut tx, &bootstrap, &body, crypto::now()).await?;
    } else {
        let hash: Option<String> =
            sqlx::query_scalar("SELECT password_hash FROM accounts WHERE username=? AND active=1")
                .bind(name)
                .fetch_optional(&mut *tx)
                .await?;
        let valid = match hash {
            Some(hash) => crypto::check_password(password, hash).await?,
            None => false,
        };
        if !valid {
            return Err("已有账号，凭据核验失败；未修改账号或密码".into());
        }
    }
    crate::d1::commit(tx, persistence.as_deref()).await?;
    pool.close().await;
    Ok(())
}
