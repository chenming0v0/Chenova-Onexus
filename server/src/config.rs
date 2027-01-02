// SPDX-License-Identifier: AGPL-3.0-only
use crate::DeployResult;
use serde::{Deserialize, Serialize};
use std::{net::IpAddr, net::SocketAddr, path::Path};

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub https_origin: String,
    pub https_bind: SocketAddr,
    pub tls_cert: String,
    pub tls_key: String,
    pub database: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub d1: Option<crate::d1::Config>,
    pub registration_mode: String,
    pub invite_hashes: Vec<String>,
    #[serde(default)]
    pub allowed_origins: Vec<String>,
    #[serde(default)]
    pub stun_endpoints: Vec<StunEndpoint>,
    #[serde(default)]
    pub relay: Option<crate::relay::config::RelayConfig>,
    #[serde(default)]
    pub relay_registry: Vec<crate::relay::config::RegistryEntry>,
    #[serde(default)]
    pub punch_bind: Option<SocketAddr>,
    #[serde(default)]
    pub punch_ticket_secret: Option<String>,
    #[serde(default)]
    pub punch_public_endpoints: Vec<crate::punch::Endpoint>,
    #[serde(default)]
    pub trusted_proxies: Vec<IpAddr>,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StunEndpoint {
    pub host: String,
    pub port: u16,
    pub transport: String,
}
pub fn origin(text: &str) -> DeployResult<String> {
    let url = url::Url::parse(text)?;
    if url.scheme() != "https"
        || url.host_str().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
        || url.path() != "/"
    {
        return Err("服务器地址必须是无路径、无用户信息的 HTTPS origin".into());
    }
    let value = url.origin().ascii_serialization();
    if value.len() > 512 {
        return Err("服务器地址过长".into());
    }
    Ok(value)
}
impl Config {
    pub fn load(path: &Path) -> DeployResult<Self> {
        let mut value: Self = serde_json::from_slice(&std::fs::read(path)?)?;
        // 容器部署习惯用环境变量注入打洞参数；未设置时沿用配置文件。
        if let Ok(bind) = std::env::var("PUNCH_BIND") {
            value.punch_bind = Some(bind.parse()?);
        }
        if let Ok(secret) = std::env::var("PUNCH_TICKET_SECRET") {
            value.punch_ticket_secret = Some(secret);
        }
        if let Ok(endpoints) = std::env::var("PUNCH_PUBLIC_ENDPOINTS") {
            value.punch_public_endpoints = serde_json::from_str(&endpoints)?;
        }
        if let Ok(proxies) = std::env::var("TRUSTED_PROXIES") {
            value.trusted_proxies = proxies
                .split(',')
                .map(str::trim)
                .filter(|item| !item.is_empty())
                .map(|item| {
                    item.parse::<IpAddr>()
                        .map_err(|_| "TRUSTED_PROXIES 包含无效 IP 地址")
                })
                .collect::<Result<Vec<_>, _>>()?;
        }
        let account = std::env::var("ONEXUS_D1_ACCOUNT_ID").ok();
        let database = std::env::var("ONEXUS_D1_DATABASE_ID").ok();
        let token = std::env::var("ONEXUS_D1_API_TOKEN_FILE").ok();
        if account.is_some() || database.is_some() || token.is_some() {
            value.d1 = Some(crate::d1::Config {
                account_id: account.ok_or("缺少 ONEXUS_D1_ACCOUNT_ID")?,
                database_id: database.ok_or("缺少 ONEXUS_D1_DATABASE_ID")?,
                api_token_file: token.ok_or("缺少 ONEXUS_D1_API_TOKEN_FILE")?.into(),
            });
        }
        value.validate()?;
        Ok(value)
    }
    pub fn validate(&self) -> DeployResult<()> {
        if let Some(d1) = &self.d1 {
            d1.validate()?;
        }
        if origin(&self.https_origin)? != self.https_origin {
            return Err("https_origin 必须规范化".into());
        }
        if !["open", "invite", "closed"].contains(&self.registration_mode.as_str()) {
            return Err("注册模式无效".into());
        }
        if self.invite_hashes.len() > 100
            || self
                .invite_hashes
                .iter()
                .any(|s| s.len() != 64 || crate::crypto::unhex(s).is_err())
        {
            return Err("邀请码摘要无效".into());
        }
        if self.allowed_origins.len() > 16 {
            return Err("允许的 origin 数量超限".into());
        }
        for item in &self.allowed_origins {
            if origin(item)? != *item {
                return Err("CORS origin 必须规范化".into());
            }
        }
        if self.stun_endpoints.len() > 4
            || self.stun_endpoints.iter().any(|e| {
                e.host.is_empty()
                    || e.host.len() > 253
                    || e.host.contains(['/', '%', '@'])
                    || e.port == 0
                    || e.transport != "udp"
            })
        {
            return Err("STUN 端点无效".into());
        }
        crate::punch::validate_config(self)?;
        if let Some(relay) = &self.relay {
            relay.validate()?;
        }
        if self.relay_registry.len() > 100 {
            return Err("注册表最多100项".into());
        }
        let mut ids = std::collections::HashSet::new();
        for entry in &self.relay_registry {
            entry.validate()?;
            if !ids.insert(&entry.id) {
                return Err("注册表ID重复".into());
            }
        }
        Ok(())
    }
}
