// SPDX-License-Identifier: AGPL-3.0-only
use super::{
    Grant, Runtime,
    policy::{self, Bucket, Quotas, Slot},
    udp,
};
use async_trait::async_trait;
use std::{
    collections::HashMap,
    net::{IpAddr, SocketAddr},
    sync::{Arc, Mutex, Weak},
    time::{Duration, Instant},
};
use stun::{attributes::*, message::*};
use tokio::{net::UdpSocket, sync::Notify};
use turn::{
    proto::{chandata::ChannelData, peeraddr::PeerAddress},
    relay::RelayAddressGenerator,
};
use webrtc_util::{Conn, Error};
type Result<T> = std::result::Result<T, Error>;
fn closed() -> Error {
    std::io::Error::new(std::io::ErrorKind::NotConnected, "TURN资源已关闭").into()
}
fn unsupported() -> Error {
    std::io::Error::new(std::io::ErrorKind::Unsupported, "仅支持未连接UDP").into()
}

pub struct Listener {
    socket: UdpSocket,
    runtime: Weak<Runtime>,
    global: Mutex<Bucket>,
    control: Mutex<HashMap<IpAddr, (Bucket, Instant)>>,
}
impl Listener {
    pub async fn bind(runtime: &Arc<Runtime>) -> std::io::Result<Self> {
        Ok(Self {
            socket: udp::bind(runtime.config.bind)?,
            runtime: Arc::downgrade(runtime),
            global: Mutex::new(Bucket::new(100_000_000, 100_000)),
            control: Mutex::new(HashMap::new()),
        })
    }
    fn admit(&self, source: IpAddr, bytes: usize) -> bool {
        let mut entries = self.control.lock().unwrap();
        entries.retain(|_, (_, at)| at.elapsed() < Duration::from_secs(60));
        if !entries.contains_key(&source) && entries.len() >= 4096 {
            return false;
        }
        let (bucket, at) = entries
            .entry(source)
            .or_insert_with(|| (Bucket::new(65536, 60), Instant::now()));
        *at = Instant::now();
        bucket.take(bytes)
    }
}
#[async_trait]
impl Conn for Listener {
    async fn connect(&self, _: SocketAddr) -> Result<()> {
        Err(unsupported())
    }
    async fn recv(&self, _: &mut [u8]) -> Result<usize> {
        Err(unsupported())
    }
    async fn send(&self, _: &[u8]) -> Result<usize> {
        Err(unsupported())
    }
    async fn recv_from(&self, buf: &mut [u8]) -> Result<(usize, SocketAddr)> {
        loop {
            let (n, source) = match self.socket.recv_from(buf).await {
                Ok(v) => v,
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::ConnectionRefused
                    ) =>
                {
                    continue;
                }
                Err(e) => return Err(e.into()),
            };
            let runtime = self.runtime.upgrade().ok_or_else(closed)?;
            *runtime.current.lock().unwrap() = None;
            if n > 1500 || !self.global.lock().unwrap().take(n) {
                continue;
            }
            // 数据报按上游allocation五元组/permission/channel验证，实际socket逐包检查授权。
            if ChannelData::is_channel_data(&buf[..n]) {
                return Ok((n, source));
            }
            let mut message = Message::new();
            if message.unmarshal_binary(&buf[..n]).is_err() || message.length as usize + 20 != n {
                continue;
            }
            if message.typ.method != METHOD_SEND && !self.admit(source.ip(), n) {
                continue;
            }
            // 当前部署不开放成对端口预留；拒绝可跨用户名转移的reservation令牌。
            if message.contains(ATTR_EVEN_PORT) || message.contains(ATTR_RESERVATION_TOKEN) {
                continue;
            }
            let mut allowed = true;
            for attr in &message.attributes.0 {
                if attr.typ == ATTR_XOR_PEER_ADDRESS {
                    let mut single = Message::new();
                    single.transaction_id = message.transaction_id;
                    single.add(ATTR_XOR_PEER_ADDRESS, &attr.value);
                    let mut peer = PeerAddress::default();
                    if peer.get_from(&single).is_err() || !policy::public_peer(peer.ip) {
                        allowed = false;
                        break;
                    }
                    // CreatePermission 按 IP 生效，标准客户端刷新权限时端口为 0。
                    if peer.port == 0
                        && !(message.typ.method == METHOD_CREATE_PERMISSION
                            && message.typ.class == CLASS_REQUEST)
                    {
                        allowed = false;
                        break;
                    }
                    // 允许同机另一分配地址，禁止利用中继访问本机非中继UDP服务。
                    if peer.port != 0
                        && peer.ip == IpAddr::V4(runtime.config.public_ip)
                        && !(runtime.config.min_port..=runtime.config.max_port).contains(&peer.port)
                    {
                        allowed = false;
                        break;
                    }
                }
            }
            if !allowed {
                continue;
            }
            if message.typ.method == METHOD_ALLOCATE && message.typ.class == CLASS_REQUEST {
                if let Ok(bytes) = message.get(ATTR_USERNAME) {
                    if let Ok(username) = String::from_utf8(bytes) {
                        *runtime.current.lock().unwrap() = Some(username);
                    }
                }
            }
            return Ok((n, source));
        }
    }
    async fn send_to(&self, buf: &[u8], target: SocketAddr) -> Result<usize> {
        Ok(self.socket.send_to(buf, target).await?)
    }
    fn local_addr(&self) -> Result<SocketAddr> {
        Ok(self.socket.local_addr()?)
    }
    fn remote_addr(&self) -> Option<SocketAddr> {
        None
    }
    // 分配关闭时上游也会关闭共享listener；listener生命周期由Server统一管理。
    async fn close(&self) -> Result<()> {
        Ok(())
    }
    fn as_any(&self) -> &(dyn std::any::Any + Send + Sync) {
        self
    }
}

pub struct Generator(pub Weak<Runtime>);
#[async_trait]
impl RelayAddressGenerator for Generator {
    fn validate(&self) -> std::result::Result<(), turn::Error> {
        Ok(())
    }
    fn supports_family(&self, use_ipv4: bool) -> bool {
        use_ipv4
    }
    async fn allocate_conn(
        &self,
        use_ipv4: bool,
        requested_port: u16,
    ) -> std::result::Result<(Arc<dyn Conn + Send + Sync>, SocketAddr), turn::Error> {
        let fail = || turn::Error::ErrClosed;
        let runtime = self.0.upgrade().ok_or_else(fail)?;
        if !use_ipv4 || requested_port != 0 {
            return Err(fail());
        }
        let username = runtime.current.lock().unwrap().clone().ok_or_else(fail)?;
        let grant = runtime
            .entries
            .lock()
            .unwrap()
            .get(&username)
            .cloned()
            .filter(|g| g.live())
            .ok_or_else(fail)?;
        let slot =
            Quotas::reserve(&runtime.quotas, &grant.device, &grant.account).ok_or_else(fail)?;
        let mut selected = None;
        for port in runtime.config.min_port..=runtime.config.max_port {
            if let Ok(sock) = udp::bind(SocketAddr::new(runtime.config.bind.ip(), port)) {
                selected = Some(sock);
                break;
            }
        }
        let socket = selected.ok_or(turn::Error::ErrMaxRetriesExceeded)?;
        if !grant.live() {
            return Err(fail());
        }
        let advertised = SocketAddr::new(
            IpAddr::V4(runtime.config.public_ip),
            socket.local_addr()?.port(),
        );
        let conn = RelaySocket {
            runtime: Arc::downgrade(&runtime),
            socket: Mutex::new(Some(Arc::new(socket))),
            grant: grant.clone(),
            slot: Mutex::new(Some(slot)),
            closed: Notify::new(),
            advertised,
            local_ip: if runtime.config.bind.ip().is_unspecified() {
                std::net::Ipv4Addr::LOCALHOST.into()
            } else {
                runtime.config.bind.ip()
            },
            public_ip: runtime.config.public_ip,
            min_port: runtime.config.min_port,
            max_port: runtime.config.max_port,
        };
        let conn: Arc<dyn Conn + Send + Sync> = Arc::new(conn);
        {
            // 与撤销共享此锁，填补库插入allocation之前的窗口；撤销先关闭真实socket。
            let mut sockets = grant.sockets.lock().unwrap();
            if !grant.live() {
                return Err(fail());
            }
            sockets.retain(|s| s.strong_count() > 0);
            sockets.push(Arc::downgrade(&conn));
        }
        Ok((conn, advertised))
    }
}
struct RelaySocket {
    runtime: Weak<Runtime>,
    socket: Mutex<Option<Arc<UdpSocket>>>,
    grant: Arc<Grant>,
    slot: Mutex<Option<Slot>>,
    closed: Notify,
    advertised: SocketAddr,
    local_ip: IpAddr,
    public_ip: std::net::Ipv4Addr,
    min_port: u16,
    max_port: u16,
}
impl RelaySocket {
    fn socket(&self) -> Result<Arc<UdpSocket>> {
        self.socket.lock().unwrap().clone().ok_or_else(closed)
    }
    fn peer(&self, addr: SocketAddr) -> bool {
        if let Some(route) = self.grant.sponsored.as_ref() {
            let Some(runtime) = self.runtime.upgrade() else {
                return false;
            };
            if addr.ip() != IpAddr::V4(self.public_ip) {
                return false;
            }
            return runtime.entries.lock().unwrap().values().any(|peer| {
                peer.sponsored.as_ref() == Some(route)
                    && peer.device != self.grant.device
                    && peer.live()
                    && peer
                        .sockets
                        .lock()
                        .unwrap()
                        .iter()
                        .filter_map(Weak::upgrade)
                        .any(|s| s.local_addr().ok() == Some(addr))
            });
        }
        policy::public_peer(addr.ip())
            && addr.port() != 0
            && (addr.ip() != IpAddr::V4(self.public_ip)
                || (self.min_port..=self.max_port).contains(&addr.port()))
    }
}
#[async_trait]
impl Conn for RelaySocket {
    async fn connect(&self, _: SocketAddr) -> Result<()> {
        Err(unsupported())
    }
    async fn recv(&self, _: &mut [u8]) -> Result<usize> {
        Err(unsupported())
    }
    async fn send(&self, _: &[u8]) -> Result<usize> {
        Err(unsupported())
    }
    async fn recv_from(&self, buf: &mut [u8]) -> Result<(usize, SocketAddr)> {
        loop {
            let notified = self.closed.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            let socket = self.socket()?;
            let (n, peer) = tokio::select! {
                _ = &mut notified => return Err(closed()),
                result = socket.recv_from(buf) => match result {
                    Ok(value) => value,
                    Err(e) if matches!(e.kind(),std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::ConnectionRefused) => continue,
                    Err(e) => return Err(e.into()),
                },
            };
            // 同机的两份临时分配经本地套接字转发，向 TURN 客户端报告原先协商的公网地址。
            let peer = if self.grant.sponsored.is_some() {
                if peer.ip() != self.local_ip {
                    continue;
                }
                SocketAddr::new(self.public_ip.into(), peer.port())
            } else {
                peer
            };
            if n <= 1452 && self.peer(peer) && self.grant.traffic(n) {
                return Ok((n, peer));
            }
            eprintln!(
                "relay 丢弃入站包: size={n} peer={peer} size_ok={} peer_ok={} live={}",
                n <= 1452,
                self.peer(peer),
                self.grant.live()
            );
        }
    }
    async fn send_to(&self, buf: &[u8], target: SocketAddr) -> Result<usize> {
        if buf.len() > 1452 || !self.peer(target) || !self.grant.traffic(buf.len()) {
            eprintln!(
                "relay 丢弃出站包: size={} peer={target} size_ok={} peer_ok={} live={}",
                buf.len(),
                buf.len() <= 1452,
                self.peer(target),
                self.grant.live()
            );
            return Ok(buf.len());
        }
        let destination = if self.grant.sponsored.is_some() {
            SocketAddr::new(self.local_ip, target.port())
        } else {
            target
        };
        Ok(self.socket()?.send_to(buf, destination).await?)
    }
    fn local_addr(&self) -> Result<SocketAddr> {
        Ok(self.advertised)
    }
    fn remote_addr(&self) -> Option<SocketAddr> {
        None
    }
    async fn close(&self) -> Result<()> {
        self.socket.lock().unwrap().take();
        self.slot.lock().unwrap().take();
        self.closed.notify_waiters();
        Ok(())
    }
    fn as_any(&self) -> &(dyn std::any::Any + Send + Sync) {
        self
    }
}
