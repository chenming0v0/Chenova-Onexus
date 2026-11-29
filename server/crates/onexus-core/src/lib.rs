// SPDX-License-Identifier: AGPL-3.0-or-later
//! Onexus 信令与账号的核心逻辑，独立于 HTTP 框架，便于测试与两套后端复用。

pub mod config;
pub mod error;
pub mod ratelimit;
pub mod signaling;
pub mod store;
pub mod ticket;

pub use error::ApiError;
