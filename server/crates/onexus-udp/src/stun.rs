// SPDX-License-Identifier: AGPL-3.0-or-later
//! STUN Binding 最小实现（RFC 8489 子集）：只处理 Binding Request → Response。

use std::net::SocketAddr;
use tokio::net::UdpSocket;
use tracing::{debug, info};

pub const MAGIC_COOKIE: u32 = 0x2112_A442;
const BINDING_REQUEST: u16 = 0x0001;
const BINDING_RESPONSE: u16 = 0x0101;
const ATTR_XOR_MAPPED_ADDRESS: u16 = 0x0020;

pub async fn serve(addr: &str) -> std::io::Result<()> {
    let socket = UdpSocket::bind(addr).await?;
    info!(%addr, "STUN 服务已启动");
    let mut buffer = [0u8; 1500];
    loop {
        let (len, peer) = socket.recv_from(&mut buffer).await?;
        if let Some(response) = build_response(&buffer[..len], peer) {
            let _ = socket.send_to(&response, peer).await;
        }
    }
}

pub fn build_response(packet: &[u8], peer: SocketAddr) -> Option<Vec<u8>> {
    if packet.len() < 20 {
        return None;
    }
    let message_type = u16::from_be_bytes([packet[0], packet[1]]);
    let magic = u32::from_be_bytes([packet[4], packet[5], packet[6], packet[7]]);
    if message_type != BINDING_REQUEST || magic != MAGIC_COOKIE {
        return None;
    }
    let transaction_id = &packet[8..20];
    let mut response = Vec::with_capacity(32);
    response.extend_from_slice(&BINDING_RESPONSE.to_be_bytes());
    response.extend_from_slice(&12u16.to_be_bytes());
    response.extend_from_slice(&MAGIC_COOKIE.to_be_bytes());
    response.extend_from_slice(transaction_id);
    response.extend_from_slice(&ATTR_XOR_MAPPED_ADDRESS.to_be_bytes());
    response.extend_from_slice(&8u16.to_be_bytes());
    match peer {
        SocketAddr::V4(v4) => {
            response.push(0);
            response.push(0x01);
            response.extend_from_slice(&(v4.port() ^ 0x2112).to_be_bytes());
            let octets = v4.ip().octets();
            let cookie = MAGIC_COOKIE.to_be_bytes();
            for (index, octet) in octets.iter().enumerate() {
                response.push(octet ^ cookie[index]);
            }
        }
        SocketAddr::V6(v6) => {
            response.push(0);
            response.push(0x02);
            response.extend_from_slice(&(v6.port() ^ 0x2112).to_be_bytes());
            let mut mask = [0u8; 16];
            mask[..4].copy_from_slice(&MAGIC_COOKIE.to_be_bytes());
            mask[4..].copy_from_slice(transaction_id);
            for (index, octet) in v6.ip().octets().iter().enumerate() {
                response.push(octet ^ mask[index]);
            }
        }
    }
    debug!(%peer, "响应 STUN Binding 请求");
    Some(response)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn 响应包含异或映射地址() {
        let mut request = Vec::new();
        request.extend_from_slice(&BINDING_REQUEST.to_be_bytes());
        request.extend_from_slice(&0u16.to_be_bytes());
        request.extend_from_slice(&MAGIC_COOKIE.to_be_bytes());
        request.extend_from_slice(&[7u8; 12]);
        let peer: SocketAddr = "203.0.113.7:51820".parse().unwrap();
        let response = build_response(&request, peer).expect("应生成响应");
        assert_eq!(&response[..2], &BINDING_RESPONSE.to_be_bytes());
        assert_eq!(&response[8..20], &[7u8; 12]);
        assert_eq!(response.len(), 32);
    }
}
