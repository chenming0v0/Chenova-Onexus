// SPDX-License-Identifier: AGPL-3.0-only
pub mod api;
pub mod cli;
pub mod config;
pub mod crypto;
pub mod d1;
pub mod dataplane;
pub mod error;
pub mod punch;
pub mod relay;
pub mod store;
pub mod tls;
pub mod web;

pub const VERSION: &str = env!("CARGO_PKG_VERSION");
pub type DeployResult<T> = Result<T, Box<dyn std::error::Error + Send + Sync>>;
