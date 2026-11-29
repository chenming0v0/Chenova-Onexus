// SPDX-License-Identifier: AGPL-3.0-or-later

use axum::response::Html;

pub async fn healthz() -> axum::Json<serde_json::Value> {
    axum::Json(serde_json::json!({ "status": "ok", "version": "0.1.0-m1" }))
}

pub async fn index() -> Html<&'static str> {
    Html(include_str!("../../static/index.html"))
}
