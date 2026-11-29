// SPDX-License-Identifier: AGPL-3.0-or-later

use super::{bearer_token, AppState};
use crate::error::HttpError;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::Json;
use onexus_core::signaling as core;
use onexus_core::ApiError;

pub async fn register(
    State(state): State<AppState>,
    Json(request): Json<core::AccountRegisterRequest>,
) -> Result<(StatusCode, Json<core::AccountRegisterResponse>), HttpError> {
    let mut store = state.store.write().await;
    let response = core::account_register(&mut store, request)?;
    Ok((StatusCode::CREATED, Json(response)))
}

pub async fn login(
    State(state): State<AppState>,
    Json(request): Json<core::AccountLoginRequest>,
) -> Result<Json<core::AccountLoginResponse>, HttpError> {
    let store = state.store.read().await;
    let response = core::account_login(&store, &state.config.ticket.secret, request)?;
    Ok(Json(response))
}

pub async fn bind_device(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(request): Json<core::BindDeviceRequest>,
) -> Result<StatusCode, HttpError> {
    let token = bearer_token(&headers).ok_or_else(|| ApiError::unauthorized("缺少会话令牌"))?;
    let account = onexus_core::ticket::verify_session_token(&state.config.ticket.secret, &token)
        .ok_or_else(|| ApiError::unauthorized("会话令牌无效或已过期"))?;
    let mut store = state.store.write().await;
    core::bind_device(&mut store, &account, request)?;
    Ok(StatusCode::NO_CONTENT)
}
