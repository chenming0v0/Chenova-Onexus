// SPDX-License-Identifier: AGPL-3.0-only
mod config;
#[cfg(test)]
mod config_tests;
mod stun;
#[cfg(test)]
mod tests;
mod ticket;

pub use config::{Endpoint, validate as validate_config};
pub use ticket::{issue_ticket, secret};

use crate::DeployResult;
use std::{
    collections::HashMap,
    net::{IpAddr, SocketAddr},
    time::{Duration, Instant},
};
use tokio::net::UdpSocket;

// 单包上限来自任务约定；限频按源 IP 计，超限与验签失败都静默丢弃。
const MAX_PACKET: usize = 576;
const BURST_PER_SECOND: u32 = 20;
const MAX_SOURCES: usize = 4096;

struct Bucket {
    start: Instant,
    count: u32,
}

pub struct Service {
    secret: Vec<u8>,
    public: Vec<Endpoint>,
    sources: HashMap<IpAddr, Bucket>,
    swept: Instant,
}

impl Service {
    pub fn new(secret: Vec<u8>, public: Vec<Endpoint>) -> Self {
        Self {
            secret,
            public,
            sources: HashMap::new(),
            swept: Instant::now(),
        }
    }

    // 探测端只收到成功响应；任何校验失败都不回包，避免被用作反射放大面。
    pub fn handle(&mut self, packet: &[u8], source: SocketAddr) -> Option<Vec<u8>> {
        self.handle_at(packet, source, Instant::now())
    }

    fn handle_at(&mut self, packet: &[u8], source: SocketAddr, now: Instant) -> Option<Vec<u8>> {
        if packet.len() > MAX_PACKET {
            return None;
        }
        if !self.admit(source.ip(), now) {
            return None;
        }
        let request = stun::Request::parse(packet)?;
        let ticket = std::str::from_utf8(request.username?).ok()?;
        let verified = ticket::verify(&self.secret, ticket, &self.public, crate::crypto::now())?;
        log::info!("punch 探测通过 sid={}", verified.sid);
        Some(stun::success(request.id, source))
    }

    fn admit(&mut self, ip: IpAddr, now: Instant) -> bool {
        if now.saturating_duration_since(self.swept) >= Duration::from_secs(1) {
            self.sources.retain(|_, bucket| {
                now.saturating_duration_since(bucket.start) < Duration::from_secs(2)
            });
            self.swept = now;
        }
        if !self.sources.contains_key(&ip) && self.sources.len() >= MAX_SOURCES {
            return false;
        }
        let bucket = self.sources.entry(ip).or_insert(Bucket {
            start: now,
            count: 0,
        });
        if now.saturating_duration_since(bucket.start) >= Duration::from_secs(1) {
            *bucket = Bucket {
                start: now,
                count: 0,
            };
        }
        if bucket.count >= BURST_PER_SECOND {
            return false;
        }
        bucket.count += 1;
        true
    }
}

pub struct Listener {
    socket: UdpSocket,
    service: Service,
}

impl Listener {
    // 返回前完成绑定，调用方只有取得 Listener 后才能宣告打洞已启动。
    pub async fn bind(bind: SocketAddr, key: &str, public: Vec<Endpoint>) -> DeployResult<Self> {
        let secret = secret(key).ok_or("PUNCH_TICKET_SECRET 必须是至少 32 字节的 base64url")?;
        let socket = UdpSocket::bind(bind).await?;
        Ok(Self {
            socket,
            service: Service::new(secret, public),
        })
    }

    pub fn local_addr(&self) -> std::io::Result<SocketAddr> {
        self.socket.local_addr()
    }

    pub async fn serve(mut self) -> DeployResult<()> {
        let mut buffer = [0u8; MAX_PACKET + 1];
        loop {
            let (len, source) = tokio::select! {
                result = self.socket.recv_from(&mut buffer) => match result {
                    Ok(value) => value,
                    Err(error) if matches!(error.kind(), std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::ConnectionRefused) => continue,
                    Err(error) => return Err(error.into()),
                },
                _ = tokio::signal::ctrl_c() => return Ok(()),
            };
            match self.service.handle(&buffer[..len], source) {
                Some(reply) => {
                    self.socket.send_to(&reply, source).await?;
                }
                None => log::debug!("punch 探测被拒绝 source={source}"),
            }
        }
    }
}
