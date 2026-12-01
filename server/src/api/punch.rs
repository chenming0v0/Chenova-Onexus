// SPDX-License-Identifier: AGPL-3.0-only
use super::{auth::Principal, input};
use crate::error::{ApiError, ApiResult};
use serde_json::Value;

// HTTP 侧不处理 UDP，能力声明保持关闭；票据 endpoint 与 cf-edge 保持一致。
pub async fn issue(_p: &Principal, body: &Value) -> ApiResult<Value> {
    input::fields(body, &["probe_public_key"], &[])?;
    let _ = input::string(body, "probe_public_key")?;
    Err(ApiError::new(503, "PUNCH_UNAVAILABLE"))
}
