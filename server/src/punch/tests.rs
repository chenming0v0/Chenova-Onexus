// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use hmac::{Hmac, Mac};
use sha2::Sha256;
use std::net::SocketAddr;

// 由 cf-edge 的 canonical + HMAC-SHA256 实际签发，用于锁定逐字节兼容性。
const JS_TICKET: &str = "p1.eyJkZXYiOiJhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhIiwiZXBzIjpbeyJob3N0IjoiMjAzLjAuMTEzLjEwIiwicG9ydCI6MzQ3OCwidHJhbnNwb3J0IjoidWRwIn1dLCJleHAiOjE3OTg3NjE2MDAsInBlZXIiOiJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiIiwicHJvYmUiOiJCd2NIQndjSEJ3Y0hCd2NIQndjSEJ3Y0hCd2NIQndjSEJ3Y0hCd2NIQndjIiwic2lkIjoiMDAxMTIyMzM0NDU1NjY3Nzg4OTlhYWJiY2NkZGVlZmYiLCJ2IjoxfQ.1D5y5UrxHGbHakGtfxbnSZGLh1ev_i3K0_Kwj5JAlWs";

fn endpoints(address: SocketAddr) -> Vec<Endpoint> {
    vec![Endpoint {
        host: address.ip().to_string(),
        port: address.port(),
        transport: "udp".into(),
    }]
}

fn secret() -> Vec<u8> {
    (0u8..32).collect()
}

fn ticket(sid: &str, exp: i64, host: &str, port: u16) -> String {
    let payload = format!(
        "{{\"dev\":\"{0}\",\"eps\":[{{\"host\":\"{host}\",\"port\":{port},\"transport\":\"udp\"}}],\"exp\":{exp},\"peer\":\"{1}\",\"probe\":\"BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc\",\"sid\":\"{sid}\",\"v\":1}}",
        "a".repeat(64),
        "b".repeat(64),
    );
    let mut hmac = Hmac::<Sha256>::new_from_slice(&secret()).unwrap();
    hmac.update(b"onexus/punch/v1\0");
    hmac.update(payload.as_bytes());
    let mac = hmac.finalize().into_bytes();
    format!(
        "p1.{}.{}",
        URL_SAFE_NO_PAD.encode(payload.as_bytes()),
        URL_SAFE_NO_PAD.encode(mac)
    )
}

fn request(id: [u8; 12], username: Option<&[u8]>) -> Vec<u8> {
    let mut attrs = Vec::new();
    if let Some(value) = username {
        attrs.extend_from_slice(&0x0006u16.to_be_bytes());
        attrs.extend_from_slice(&(value.len() as u16).to_be_bytes());
        attrs.extend_from_slice(value);
        while !attrs.len().is_multiple_of(4) {
            attrs.push(0);
        }
    }
    let mut packet = Vec::new();
    packet.extend_from_slice(&0x0001u16.to_be_bytes());
    packet.extend_from_slice(&(attrs.len() as u16).to_be_bytes());
    packet.extend_from_slice(&[0x21, 0x12, 0xa4, 0x42]);
    packet.extend_from_slice(&id);
    packet.extend_from_slice(&attrs);
    packet
}

fn mapped(packet: &[u8]) -> SocketAddr {
    assert_eq!(u16::from_be_bytes([packet[0], packet[1]]), 0x0101);
    assert_eq!(
        packet.len(),
        20 + usize::from(u16::from_be_bytes([packet[2], packet[3]]))
    );
    let mut offset = 20;
    while offset < packet.len() {
        let kind = u16::from_be_bytes([packet[offset], packet[offset + 1]]);
        let size = usize::from(u16::from_be_bytes([packet[offset + 2], packet[offset + 3]]));
        if kind == 0x0020 {
            let value = &packet[offset + 4..offset + 4 + size];
            let port = u16::from_be_bytes([value[2], value[3]]) ^ 0x2112;
            let mask: Vec<u8> = [&packet[4..8], &packet[8..20]].concat();
            let ip: Vec<u8> = value[4..].iter().zip(&mask).map(|(a, b)| a ^ b).collect();
            return SocketAddr::new(
                std::net::IpAddr::V4(std::net::Ipv4Addr::new(ip[0], ip[1], ip[2], ip[3])),
                port,
            );
        }
        offset = (offset + 4 + size + 3) & !3;
    }
    panic!("响应缺少 XOR-MAPPED-ADDRESS");
}

#[test]
fn js_ticket_verifies_byte_for_byte() {
    let local: SocketAddr = "203.0.113.10:3478".parse().unwrap();
    let verified = ticket::verify(&secret(), JS_TICKET, &endpoints(local), 1_798_761_000).unwrap();
    assert_eq!(verified.sid, "00112233445566778899aabbccddeeff");
    assert_eq!(verified.dev, "a".repeat(64));
    assert_eq!(verified.peer, "b".repeat(64));
    assert_eq!(
        ticket::secret("AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8").unwrap(),
        secret()
    );
}

#[test]
fn tampered_mac_is_rejected() {
    let local: SocketAddr = "203.0.113.10:3478".parse().unwrap();
    let mut ticket = JS_TICKET.to_owned();
    ticket.pop();
    ticket.push(if JS_TICKET.ends_with('A') { 'B' } else { 'A' });
    assert!(ticket::verify(&secret(), &ticket, &endpoints(local), 1_798_761_000).is_none());
}

#[test]
fn expired_ticket_is_rejected() {
    let local: SocketAddr = "203.0.113.10:3478".parse().unwrap();
    let now = 1_798_761_600;
    assert!(ticket::verify(&secret(), JS_TICKET, &endpoints(local), now).is_none());
}

#[test]
fn wrong_endpoint_is_rejected() {
    let now = 1_798_761_000;
    let other_host: SocketAddr = "203.0.113.11:3478".parse().unwrap();
    let other_port: SocketAddr = "203.0.113.10:3479".parse().unwrap();
    assert!(ticket::verify(&secret(), JS_TICKET, &endpoints(other_host), now).is_none());
    assert!(ticket::verify(&secret(), JS_TICKET, &endpoints(other_port), now).is_none());
}

#[test]
fn endpoint_identity_does_not_use_wildcard_bind() {
    let wildcard: SocketAddr = "0.0.0.0:3478".parse().unwrap();
    assert!(ticket::verify(&secret(), JS_TICKET, &endpoints(wildcard), 1_798_761_000).is_none());
}

#[test]
fn missing_username_is_silent() {
    let local: SocketAddr = "203.0.113.10:3478".parse().unwrap();
    let mut service = Service::new(secret(), endpoints(local));
    let source: SocketAddr = "198.51.100.7:5000".parse().unwrap();
    assert!(service.handle(&request([1; 12], None), source).is_none());
}

#[test]
fn oversized_packet_is_dropped() {
    let local: SocketAddr = "203.0.113.10:3478".parse().unwrap();
    let mut service = Service::new(secret(), endpoints(local));
    let source: SocketAddr = "198.51.100.7:5000".parse().unwrap();
    let mut packet = request([1; 12], Some(JS_TICKET.as_bytes()));
    packet.resize(MAX_PACKET + 1, 0);
    assert!(service.handle(&packet, source).is_none());
}

#[test]
fn valid_probe_returns_xor_mapped_address() {
    let local: SocketAddr = "203.0.113.10:3478".parse().unwrap();
    let mut service = Service::new(secret(), endpoints(local));
    let source: SocketAddr = "198.51.100.7:5000".parse().unwrap();
    let fresh = ticket(
        "00112233445566778899aabbccddeeff",
        crate::crypto::now() + 30,
        "203.0.113.10",
        3478,
    );
    let reply = service
        .handle(&request([9; 12], Some(fresh.as_bytes())), source)
        .unwrap();
    assert_eq!(mapped(&reply), source);
}

#[test]
fn rate_limit_drops_excess_silently() {
    let local: SocketAddr = "203.0.113.10:3478".parse().unwrap();
    let mut service = Service::new(secret(), endpoints(local));
    let source: SocketAddr = "198.51.100.7:5000".parse().unwrap();
    let fresh = ticket(
        "00112233445566778899aabbccddeeff",
        crate::crypto::now() + 30,
        "203.0.113.10",
        3478,
    );
    let packet = request([9; 12], Some(fresh.as_bytes()));
    let start = Instant::now();
    for _ in 0..BURST_PER_SECOND {
        assert!(service.handle_at(&packet, source, start).is_some());
    }
    assert!(service.handle_at(&packet, source, start).is_none());
    assert!(
        service
            .handle_at(&packet, source, start + Duration::from_secs(2))
            .is_some()
    );
}

#[tokio::test]
async fn udp_end_to_end() {
    let public = vec![Endpoint {
        host: "stun.example.invalid".into(),
        port: 443,
        transport: "udp".into(),
    }];
    let key = URL_SAFE_NO_PAD.encode(secret());
    let listener = Listener::bind("127.0.0.1:0".parse().unwrap(), &key, public)
        .await
        .unwrap();
    let bind = listener.local_addr().unwrap();
    let task = tokio::spawn(listener.serve());
    let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let ticket = ticket(
        "00112233445566778899aabbccddeeff",
        crate::crypto::now() + 30,
        "stun.example.invalid",
        443,
    );
    client
        .send_to(&request([9; 12], Some(ticket.as_bytes())), bind)
        .await
        .unwrap();
    let mut buffer = [0u8; MAX_PACKET];
    let (len, _) = tokio::time::timeout(Duration::from_millis(500), client.recv_from(&mut buffer))
        .await
        .unwrap()
        .unwrap();
    let address = mapped(&buffer[..len]);
    assert_eq!(address.port(), client.local_addr().unwrap().port());
    assert!(address.ip().is_loopback());
    task.abort();
    let _ = task.await;
}

#[test]
fn shared_cf_vectors_verify_with_fingerprint() {
    let fixture: serde_json::Value =
        serde_json::from_str(include_str!("../../../tests/fixtures/punch.json")).unwrap();
    let now = fixture["now"].as_i64().unwrap();
    for vector in fixture["cases"].as_array().unwrap() {
        let Some(token) = vector["ticket"].as_str() else {
            continue;
        };
        let public: Vec<Endpoint> = serde_json::from_value(vector["endpoints"].clone()).unwrap();
        assert!(ticket::verify(&secret(), token, &public, now).is_some());
        let packet = crate::crypto::unhex(vector["packet_hex"].as_str().unwrap()).unwrap();
        assert_eq!(
            packet.len(),
            vector["packet_bytes"].as_u64().unwrap() as usize
        );
        assert!(packet.len() <= MAX_PACKET);
        let parsed = stun::Request::parse(&packet).unwrap();
        assert_eq!(parsed.username.unwrap(), token.as_bytes());
    }
}

#[tokio::test]
async fn bind_error_is_returned_before_start() {
    let occupied = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let bind = occupied.local_addr().unwrap();
    let result = Listener::bind(bind, &URL_SAFE_NO_PAD.encode(secret()), endpoints(bind)).await;
    assert!(result.is_err());
}
