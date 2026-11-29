// SPDX-License-Identifier: AGPL-3.0-only
use axum::{
    body::Body,
    http::{HeaderValue, StatusCode},
    response::Response,
};
include!(concat!(env!("OUT_DIR"), "/web_assets.rs"));
pub fn serve(path: &str) -> Option<Response> {
    let path = if path == "/" { "/index.html" } else { path };
    let bytes = ASSETS.iter().find(|(name, _)| *name == path)?.1;
    let mime = if path.ends_with(".html") {
        "text/html; charset=utf-8"
    } else if path.ends_with(".css") {
        "text/css; charset=utf-8"
    } else if path.ends_with(".js") {
        "text/javascript; charset=utf-8"
    } else if path.ends_with(".yaml") {
        "application/yaml; charset=utf-8"
    } else if path.ends_with(".svg") {
        "image/svg+xml"
    } else if path.ends_with(".png") {
        "image/png"
    } else if path.ends_with(".woff2") {
        "font/woff2"
    } else {
        "image/x-icon"
    };
    let mut response = Response::new(Body::from(bytes));
    *response.status_mut() = StatusCode::OK;
    response
        .headers_mut()
        .insert("content-type", HeaderValue::from_static(mime));
    Some(response)
}
