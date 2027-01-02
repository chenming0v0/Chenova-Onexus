// SPDX-License-Identifier: AGPL-3.0-only
use std::net::{IpAddr, SocketAddr};

const COOKIE: [u8; 4] = [0x21, 0x12, 0xa4, 0x42];
const BINDING_REQUEST: u16 = 0x0001;
const BINDING_SUCCESS: u16 = 0x0101;
const USERNAME: u16 = 0x0006;
const XOR_MAPPED_ADDRESS: u16 = 0x0020;

pub struct Request<'a> {
    pub id: [u8; 12],
    pub username: Option<&'a [u8]>,
}

impl<'a> Request<'a> {
    // 只接受长度自洽的 RFC 5389 Binding Request；其余报文一律丢弃。
    pub fn parse(packet: &'a [u8]) -> Option<Self> {
        if packet.len() < 20 || packet[0] & 0xc0 != 0 {
            return None;
        }
        if u16::from_be_bytes([packet[0], packet[1]]) != BINDING_REQUEST || packet[4..8] != COOKIE {
            return None;
        }
        let length = usize::from(u16::from_be_bytes([packet[2], packet[3]]));
        if !length.is_multiple_of(4) || packet.len() != 20 + length {
            return None;
        }
        let id = packet[8..20].try_into().ok()?;
        let mut username = None;
        let mut offset = 20;
        while offset < packet.len() {
            if packet.len() - offset < 4 {
                return None;
            }
            let kind = u16::from_be_bytes([packet[offset], packet[offset + 1]]);
            let size = usize::from(u16::from_be_bytes([packet[offset + 2], packet[offset + 3]]));
            let end = (offset + 4).checked_add(size)?;
            let padded = (end + 3) & !3;
            if padded > packet.len() {
                return None;
            }
            if kind == USERNAME && username.is_none() {
                username = Some(&packet[offset + 4..end]);
            }
            offset = padded;
        }
        Some(Self { id, username })
    }
}

// 按 RFC 5389 编码 XOR-MAPPED-ADDRESS；响应只回显来源地址，不携带其他属性。
pub fn success(id: [u8; 12], address: SocketAddr) -> Vec<u8> {
    let mut value = Vec::with_capacity(20);
    value.push(0);
    value.push(if address.is_ipv4() { 1 } else { 2 });
    value.extend_from_slice(&(address.port() ^ 0x2112).to_be_bytes());
    let mut mask = [0u8; 16];
    mask[..4].copy_from_slice(&COOKIE);
    mask[4..].copy_from_slice(&id);
    match address.ip() {
        IpAddr::V4(ip) => value.extend(ip.octets().iter().zip(&mask).map(|(a, b)| a ^ b)),
        IpAddr::V6(ip) => value.extend(ip.octets().iter().zip(&mask).map(|(a, b)| a ^ b)),
    }
    let mut packet = Vec::with_capacity(24 + value.len());
    packet.extend_from_slice(&BINDING_SUCCESS.to_be_bytes());
    packet.extend_from_slice(&((4 + value.len()) as u16).to_be_bytes());
    packet.extend_from_slice(&COOKIE);
    packet.extend_from_slice(&id);
    packet.extend_from_slice(&XOR_MAPPED_ADDRESS.to_be_bytes());
    packet.extend_from_slice(&(value.len() as u16).to_be_bytes());
    packet.extend_from_slice(&value);
    packet
}
