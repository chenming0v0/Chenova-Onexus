// SPDX-License-Identifier: AGPL-3.0-or-later

use serde::{Deserialize, Serialize};
use std::path::Path;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Config {
    #[serde(default)]
    pub server: ServerConfig,
    #[serde(default)]
    pub tls: TlsConfig,
    #[serde(default)]
    pub limits: Limits,
    #[serde(default)]
    pub ticket: TicketConfig,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServerConfig {
    pub https_addr: String,
    pub udp_addr: String,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            https_addr: "0.0.0.0:443".into(),
            udp_addr: "0.0.0.0:3478".into(),
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TlsConfig {
    pub cert_path: String,
    pub key_path: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Limits {
    pub register_per_min: u32,
    pub address_per_min: u32,
    pub session_per_min: u32,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            register_per_min: 6,
            address_per_min: 30,
            session_per_min: 12,
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TicketConfig {
    pub secret: String,
}

impl Config {
    pub fn load(path: impl AsRef<Path>) -> Result<Self, String> {
        let text = std::fs::read_to_string(path.as_ref())
            .map_err(|error| format!("读取配置失败 {}: {error}", path.as_ref().display()))?;
        toml::from_str(&text).map_err(|error| format!("配置解析失败: {error}"))
    }

    pub fn to_toml(&self) -> String {
        toml::to_string_pretty(self).unwrap_or_default()
    }
}
