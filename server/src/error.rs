// SPDX-License-Identifier: AGPL-3.0-only
use axum::{
    http::{HeaderValue, StatusCode},
    response::{IntoResponse, Response},
};
use serde_json::json;

#[derive(Debug)]
pub struct ApiError {
    pub status: u16,
    pub code: &'static str,
    pub retry: Option<i64>,
}
pub type ApiResult<T> = Result<T, ApiError>;
impl ApiError {
    pub fn new(status: u16, code: &'static str) -> Self {
        Self {
            status,
            code,
            retry: None,
        }
    }
    pub fn invalid() -> Self {
        Self::new(400, "INVALID_REQUEST")
    }
    pub fn missing() -> Self {
        Self::new(404, "NOT_FOUND")
    }
    pub fn unauthenticated() -> Self {
        Self::new(401, "UNAUTHENTICATED")
    }
    pub fn forbidden() -> Self {
        Self::new(403, "FORBIDDEN")
    }
    pub fn conflict() -> Self {
        Self::new(409, "STATE_CONFLICT")
    }
    pub fn quota() -> Self {
        Self {
            status: 429,
            code: "QUOTA_EXCEEDED",
            retry: Some(60),
        }
    }
    pub fn rate(seconds: i64) -> Self {
        Self {
            status: 429,
            code: "RATE_LIMITED",
            retry: Some(seconds.clamp(1, 86400)),
        }
    }
    pub fn response(&self, id: &str) -> Response {
        let message = match self.status {
            400 => "请求字段或格式无效。",
            401 => "凭据无效或已过期。",
            403 => "当前凭据不允许此操作。",
            404 => "资源不存在或不可见。",
            409 => "资源状态或请求版本冲突。",
            410 => "资源或操作窗口已过期。",
            413 => "请求正文超过大小限制。",
            415 => "仅支持 UTF-8 JSON 和 identity 内容编码。",
            422 => "不支持请求的协议或能力。",
            429 => "请求频率或资源配额已达上限。",
            _ => "服务暂时不可用。",
        };
        let mut body = json!({"error":{"code":self.code,"message":message,"request_id":id}});
        if let Some(retry) = self.retry {
            body["error"]["retry_after_seconds"] = json!(retry);
        }
        let mut response = (
            StatusCode::from_u16(self.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR),
            [("content-type", "application/json")],
            body.to_string(),
        )
            .into_response();
        if self.status == 401 {
            response.headers_mut().insert(
                "www-authenticate",
                HeaderValue::from_static("Bearer realm=\"onexus\""),
            );
        }
        if let Some(retry) = self.retry {
            response.headers_mut().insert(
                "retry-after",
                HeaderValue::from_str(&retry.to_string()).unwrap(),
            );
        }
        response
    }
}
impl From<sqlx::Error> for ApiError {
    fn from(_: sqlx::Error) -> Self {
        Self::new(503, "STORE_UNAVAILABLE")
    }
}
impl std::fmt::Display for ApiError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.code)
    }
}
impl std::error::Error for ApiError {}
