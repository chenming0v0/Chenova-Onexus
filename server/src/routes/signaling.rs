// SPDX-License-Identifier: AGPL-3.0-or-later

use super::{bearer_token, AppState};
use crate::error::HttpError;
use axum::extract::State;
use axum::http::HeaderMap;
use axum::Json;
use onexus_core::signaling as core;
use onexus_core::ApiError;

fn require_device(state: &AppState, headers: &HeaderMap) -> Result<String, ApiError> {
    let token = bearer_token(headers).ok_or_else(|| ApiError::unauthorized("缺少票据"))?;
    onexus_core::ticket::verify_ticket(&state.config.ticket.secret, &token)
        .ok_or_else(|| ApiError::unauthorized("票据无效或已过期"))
}

fn check_limiter(state: &AppState, key: &str, limit: u32) -> Result<(), ApiError> {
    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_millis() as u64)
        .unwrap_or(0);
    state
        .limiter
        .lock()
        .expect("限频器锁可用")
        .check(key, limit, now_ms)
        .map_err(|retry| {
            ApiError::new(
                429,
                "RATE_LIMITED",
                format!("请求过于频繁，{retry}s 后重试"),
            )
        })
}

pub async fn register(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(request): Json<core::RegisterRequest>,
) -> Result<Json<core::RegisterResponse>, HttpError> {
    check_limiter(
        &state,
        &format!("register:{}", request.device_id),
        state.config.limits.register_per_min,
    )?;
    let observed = headers
        .get("cf-connecting-ip")
        .or_else(|| headers.get("x-forwarded-for"))
        .and_then(|value| value.to_str().ok())
        .unwrap_or("unknown")
        .to_string();
    let mut store = state.store.write().await;
    let response = core::register(&mut store, &state.config.ticket.secret, request, observed)?;
    Ok(Json(response))
}

pub async fn address(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(request): Json<core::AddressRequest>,
) -> Result<Json<core::AddressResponse>, HttpError> {
    let device = require_device(&state, &headers)?;
    check_limiter(
        &state,
        &format!("address:{device}"),
        state.config.limits.address_per_min,
    )?;
    let mut store = state.store.write().await;
    Ok(Json(core::address(&mut store, &device, request)?))
}

pub async fn candidates(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(request): Json<core::CandidatesRequest>,
) -> Result<Json<core::CandidatesResponse>, HttpError> {
    let device = require_device(&state, &headers)?;
    check_limiter(&state, &format!("candidates:{device}"), 60)?;
    let mut store = state.store.write().await;
    Ok(Json(core::submit_candidates(&mut store, &device, request)?))
}

pub async fn session(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(request): Json<core::SessionRequest>,
) -> Result<Json<core::SessionResponse>, HttpError> {
    let device = require_device(&state, &headers)?;
    check_limiter(
        &state,
        &format!("session:{device}"),
        state.config.limits.session_per_min,
    )?;
    let mut store = state.store.write().await;
    Ok(Json(core::create_session(&mut store, &device, request)?))
}
