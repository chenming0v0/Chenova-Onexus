// SPDX-License-Identifier: AGPL-3.0-or-later

pub mod accounts;
pub mod admin;
pub mod signaling;

use axum::routing::{get, post};
use axum::Router;
use onexus_core::config::Config;
use onexus_core::ratelimit::RateLimiter;
use onexus_core::store::MemStore;
use std::sync::{Arc, Mutex};
use tokio::sync::RwLock;

#[derive(Clone)]
pub struct AppState {
    pub store: Arc<RwLock<MemStore>>,
    pub limiter: Arc<Mutex<RateLimiter>>,
    pub config: Arc<Config>,
}

impl AppState {
    pub fn new(config: Config) -> Self {
        Self {
            store: Arc::new(RwLock::new(MemStore::default())),
            limiter: Arc::new(Mutex::new(RateLimiter::default())),
            config: Arc::new(config),
        }
    }
}

pub fn router(state: AppState) -> Router {
    Router::new()
        .route("/healthz", get(admin::healthz))
        .route("/v0/register", post(signaling::register))
        .route("/v0/address", post(signaling::address))
        .route("/v0/candidates", post(signaling::candidates))
        .route("/v0/session", post(signaling::session))
        .route("/v1/account/register", post(accounts::register))
        .route("/v1/account/login", post(accounts::login))
        .route("/v1/account/devices", post(accounts::bind_device))
        .route("/admin", get(admin::index))
        .route("/admin/", get(admin::index))
        .route("/", get(admin::index))
        .layer(tower_http::cors::CorsLayer::permissive())
        .with_state(state)
}

pub fn bearer_token(headers: &axum::http::HeaderMap) -> Option<String> {
    headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "))
        .map(str::to_string)
}
