// SPDX-License-Identifier: AGPL-3.0-or-later

mod error;
mod https;
mod routes;

use clap::Parser;
use onexus_core::config::Config;
use tracing_subscriber::EnvFilter;

#[derive(Debug, Parser)]
#[command(
    name = "onexus-server",
    version,
    about = "Chenova-Onexus all-in-one 信令服务器"
)]
struct Cli {
    #[arg(long, default_value = "config.toml", help = "配置文件路径")]
    config: String,
    #[arg(long, help = "打印当前证书 SHA-256 指纹后退出")]
    print_fingerprint: bool,
    #[arg(long, help = "开发模式：证书缺失时生成自签证书后继续")]
    dev_self_signed: bool,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();
    let cli = Cli::parse();
    let config = Config::load(&cli.config).map_err(anyhow::Error::msg)?;
    if cli.dev_self_signed {
        ensure_dev_cert(&config.tls)?;
    }
    if cli.print_fingerprint {
        let fingerprint = https::cert_fingerprint(&config.tls.cert_path)?;
        println!("SHA256:{fingerprint}");
        return Ok(());
    }
    let state = routes::AppState::new(config.clone());
    let app = routes::router(state);
    tracing::info!(https = %config.server.https_addr, udp = %config.server.udp_addr, "Onexus server 启动");
    tokio::try_join!(
        https::serve(config.server.https_addr.clone(), config.tls.clone(), app),
        async {
            onexus_udp::stun::serve(&config.server.udp_addr)
                .await
                .map_err(anyhow::Error::from)
        }
    )?;
    Ok(())
}

/// 开发/CI 模式：证书不存在时生成 localhost 自签证书。
fn ensure_dev_cert(tls: &onexus_core::config::TlsConfig) -> anyhow::Result<()> {
    use std::path::Path;
    if !tls.cert_path.is_empty()
        && !tls.key_path.is_empty()
        && Path::new(&tls.cert_path).exists()
        && Path::new(&tls.key_path).exists()
    {
        return Ok(());
    }
    if tls.cert_path.is_empty() || tls.key_path.is_empty() {
        anyhow::bail!("未配置证书路径，无法生成开发自签证书");
    }
    let rcgen::CertifiedKey { cert, signing_key } =
        rcgen::generate_simple_self_signed(vec!["localhost".into(), "127.0.0.1".into()])?;
    for path in [&tls.cert_path, &tls.key_path] {
        if let Some(parent) = Path::new(path).parent() {
            std::fs::create_dir_all(parent)?;
        }
    }
    std::fs::write(&tls.cert_path, cert.pem())?;
    std::fs::write(&tls.key_path, signing_key.serialize_pem())?;
    tracing::info!(cert = %tls.cert_path, key = %tls.key_path, "已生成开发自签证书");
    Ok(())
}
