// SPDX-License-Identifier: AGPL-3.0-only
use crate::DeployResult;
use serde::{Deserialize, Serialize};
use std::net::{Ipv4Addr, SocketAddr};

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RelayConfig {
    pub enabled: bool,
    pub bind: SocketAddr,
    pub public_ip: Ipv4Addr,
    pub min_port: u16,
    pub max_port: u16,
    pub bytes_per_second: u64,
    pub packets_per_second: u64,
}
impl RelayConfig {
    pub fn new(public_ip: Ipv4Addr) -> Self {
        Self {
            enabled: true,
            bind: "0.0.0.0:3478".parse().unwrap(),
            public_ip,
            min_port: 49152,
            max_port: 49279,
            bytes_per_second: 4_000_000,
            packets_per_second: 8000,
        }
    }
    pub fn validate(&self) -> DeployResult<()> {
        if !self.bind.is_ipv4()
            || self.bind.port() == 0
            || !super::policy::public_v4(self.public_ip)
            || self.min_port < 1024
            || self.max_port < self.min_port
            || self.max_port - self.min_port > 4095
            || (self.min_port..=self.max_port).contains(&self.bind.port())
            || !(65536..=50_000_000).contains(&self.bytes_per_second)
            || !(100..=50_000).contains(&self.packets_per_second)
        {
            return Err("TURN需要公网IPv4、独立UDP监听、1024以上有界端口范围及有效速率".into());
        }
        Ok(())
    }
    pub fn url(&self) -> String {
        format!("turn:{}:{}?transport=udp", self.public_ip, self.bind.port())
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RegistryEntry {
    pub id: String,
    pub label: String,
    pub https_origin: String,
    pub turn_urls: Vec<String>,
}
impl RegistryEntry {
    pub fn validate(&self) -> DeployResult<()> {
        if self.id.is_empty()
            || self.id.len() > 64
            || !self
                .id
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
            || self.label.is_empty()
            || self.label.chars().count() > 80
            || crate::config::origin(&self.https_origin)? != self.https_origin
            || self.turn_urls.is_empty()
            || self.turn_urls.len() > 4
        {
            return Err("中继注册表条目无效".into());
        }
        for value in &self.turn_urls {
            let address = value
                .strip_prefix("turn:")
                .and_then(|s| s.strip_suffix("?transport=udp"))
                .ok_or("注册表只支持TURN/UDP IPv4地址")?;
            let address: SocketAddr = address.parse()?;
            if !matches!(address.ip(), std::net::IpAddr::V4(ip) if super::policy::public_v4(ip))
                || address.port() == 0
            {
                return Err("注册表TURN地址必须是公网IPv4".into());
            }
        }
        Ok(())
    }
}
