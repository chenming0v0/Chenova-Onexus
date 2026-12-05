// SPDX-License-Identifier: AGPL-3.0-only
use crate::{DeployResult, config::Config};
use serde::{Deserialize, Serialize};
use std::net::IpAddr;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Endpoint {
    pub host: String,
    pub port: u16,
    pub transport: String,
}

pub fn validate(config: &Config) -> DeployResult<()> {
    let enabled = config.punch_bind.is_some();
    let has_public = !config.punch_public_endpoints.is_empty();
    if enabled != config.punch_ticket_secret.is_some() || enabled != has_public {
        return Err(
            "punch_bind、punch_ticket_secret 与非空 punch_public_endpoints 必须同时配置".into(),
        );
    }
    if let Some(secret) = &config.punch_ticket_secret
        && super::secret(secret).is_none()
    {
        return Err("打洞票据密钥必须是至少 32 字节的规范 base64url".into());
    }
    if config.punch_public_endpoints.len() > 4
        || config.punch_public_endpoints.iter().any(|endpoint| {
            endpoint.host.is_empty()
                || endpoint.host.len() > 253
                || endpoint.host.contains(['/', '%', '@'])
                || endpoint.port == 0
                || endpoint.transport != "udp"
        })
    {
        return Err("打洞公开端点无效".into());
    }
    if let Some(bind) = config.punch_bind {
        if bind.port() == 0 {
            return Err("打洞监听端口不能为零".into());
        }
        if let Some(relay) = config.relay.as_ref().filter(|r| r.enabled) {
            let wildcard_v4 =
                bind.is_ipv4() && (bind.ip().is_unspecified() || relay.bind.ip().is_unspecified());
            let overlaps = bind.ip() == relay.bind.ip()
                || wildcard_v4
                || matches!(bind.ip(), IpAddr::V6(ip) if ip.is_unspecified());
            if overlaps
                && (bind.port() == relay.bind.port()
                    || (relay.min_port..=relay.max_port).contains(&bind.port()))
            {
                return Err("打洞监听与 TURN 监听或分配端口冲突，请配置独立 UDP 端口".into());
            }
        }
    }
    Ok(())
}
