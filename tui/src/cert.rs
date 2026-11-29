// SPDX-License-Identifier: AGPL-3.0-or-later

use anyhow::Context;
use rcgen::{CertificateParams, DnType, KeyPair, SanType};
use sha2::{Digest, Sha256};
use std::net::IpAddr;

pub struct GeneratedCert {
    pub cert_pem: String,
    pub key_pem: String,
    pub fingerprint: String,
}

pub fn generate(host: &str) -> anyhow::Result<GeneratedCert> {
    let key_pair = KeyPair::generate().context("生成密钥对失败")?;
    let mut params =
        CertificateParams::new(vec!["localhost".to_string()]).context("创建证书参数失败")?;
    params
        .distinguished_name
        .push(DnType::CommonName, "MoFo Onexus");
    if let Ok(ip) = host.parse::<IpAddr>() {
        params.subject_alt_names.push(SanType::IpAddress(ip));
    } else if host != "localhost" {
        params
            .subject_alt_names
            .push(SanType::DnsName(host.try_into().context("主机名非法")?));
    }
    let cert = params.self_signed(&key_pair).context("签发自签证书失败")?;
    let digest = Sha256::digest(cert.der());
    Ok(GeneratedCert {
        cert_pem: cert.pem(),
        key_pem: key_pair.serialize_pem(),
        fingerprint: format_fingerprint(&digest),
    })
}

pub fn format_fingerprint(digest: &[u8]) -> String {
    digest
        .iter()
        .map(|byte| format!("{byte:02X}"))
        .collect::<Vec<_>>()
        .join(":")
}

#[test]
fn 指纹格式为冒号分隔大写() {
    let text = format_fingerprint(&[0xAB, 0xCD]);
    assert_eq!(text, "AB:CD");
}
