// SPDX-License-Identifier: AGPL-3.0-only
use crate::DeployResult;
use std::{
    collections::HashMap,
    net::{IpAddr, SocketAddr},
    time::{Duration, Instant},
};
use tokio::net::UdpSocket;

struct Bucket {
    start: Instant,
    count: u32,
}
// 使用 Ornova 的严格 STUN 解析和编码；最多 2.6 倍响应，绝不转发请求中的地址。
pub fn response(packet: &[u8], source: SocketAddr) -> Option<Vec<u8>> {
    if packet.len() < 20 || packet.len() > 1200 {
        return None;
    }
    let response = ornova::stun::binding_response(packet, source).ok()?;
    if response.len() > packet.len() * 3 || response.len() > 1200 {
        return None;
    }
    Some(response)
}
pub async fn serve(bind: SocketAddr) -> DeployResult<()> {
    let socket = UdpSocket::bind(bind).await?;
    println!("STUN 协调器已监听 {}", socket.local_addr()?);
    let mut buffer = [0u8; 1201];
    let mut sources: HashMap<IpAddr, Bucket> = HashMap::new();
    let mut global = Bucket {
        start: Instant::now(),
        count: 0,
    };
    loop {
        let (len, source) = tokio::select! {
            result=socket.recv_from(&mut buffer)=>match result{Ok(v)=>v,Err(e) if matches!(e.kind(),std::io::ErrorKind::ConnectionReset|std::io::ErrorKind::ConnectionRefused)=>continue,Err(e)=>return Err(e.into())},
            _=tokio::signal::ctrl_c()=>return Ok(()),
        };
        let now = Instant::now();
        if now.duration_since(global.start) >= Duration::from_secs(1) {
            global = Bucket {
                start: now,
                count: 0,
            };
            sources.retain(|_, b| now.duration_since(b.start) < Duration::from_secs(60));
        }
        if global.count >= 1000 {
            continue;
        }
        global.count += 1;
        if !sources.contains_key(&source.ip()) && sources.len() >= 4096 {
            continue;
        }
        let bucket = sources.entry(source.ip()).or_insert(Bucket {
            start: now,
            count: 0,
        });
        if now.duration_since(bucket.start) >= Duration::from_secs(60) {
            *bucket = Bucket {
                start: now,
                count: 0,
            };
        }
        if bucket.count >= 60 {
            continue;
        }
        bucket.count += 1;
        if let Some(reply) = response(&buffer[..len], source) {
            socket.send_to(&reply, source).await?;
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_bounded_binding() {
        let source = "127.0.0.1:12345".parse().unwrap();
        let id = [7; 12];
        let packet = ornova::stun::encode_binding_request(id);
        let reply = response(&packet, source).unwrap();
        assert_eq!(
            ornova::stun::decode_binding_success(&reply, id).unwrap(),
            source
        );
        assert!(reply.len() <= packet.len() * 3);
        assert!(response(&reply, source).is_none());
        assert!(response(&[0; 1201], source).is_none());
        let mut bad = packet;
        bad[2] = 1;
        assert!(response(&bad, source).is_none());
    }
}
