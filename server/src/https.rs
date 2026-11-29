// SPDX-License-Identifier: AGPL-3.0-or-later

use anyhow::{anyhow, Context};
use axum::Router;
use axum_server::tls_rustls::RustlsConfig;
use onexus_core::config::TlsConfig;
use sha2::{Digest, Sha256};
use std::net::SocketAddr;
use std::path::Path;

pub async fn serve(addr: String, tls: TlsConfig, app: Router) -> anyhow::Result<()> {
    if tls.cert_path.is_empty() || tls.key_path.is_empty() {
        return Err(anyhow!("未配置 TLS 证书。请先运行 onexus-tui 生成自签证书，或在 config.toml 指定 certbot 证书路径"));
    }
    let listener_addr: SocketAddr = addr
        .parse()
        .with_context(|| format!("HTTPS 地址非法: {addr}"))?;
    let config = RustlsConfig::from_pem_file(&tls.cert_path, &tls.key_path)
        .await
        .with_context(|| format!("加载证书失败: {} / {}", tls.cert_path, tls.key_path))?;
    tracing::info!(%listener_addr, "HTTPS 服务已启动");
    axum_server::bind_rustls(listener_addr, config)
        .serve(app.into_make_service())
        .await
        .context("HTTPS 服务异常")
}

/// 读取 PEM 证书，返回 SHA-256 指纹（大写冒号分隔）。
pub fn cert_fingerprint(cert_path: &str) -> anyhow::Result<String> {
    let data = std::fs::read(Path::new(cert_path))
        .with_context(|| format!("读取证书失败: {cert_path}"))?;
    let mut reader = std::io::BufReader::new(data.as_slice());
    let certs = rustls_pemfile::certs(&mut reader).collect::<Result<Vec<_>, _>>()?;
    let first = certs
        .first()
        .ok_or_else(|| anyhow!("证书文件中没有 CERTIFICATE 块"))?;
    let digest = Sha256::digest(first.as_ref());
    Ok(digest
        .iter()
        .map(|byte| format!("{byte:02X}"))
        .collect::<Vec<_>>()
        .join(":"))
}
