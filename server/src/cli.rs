// SPDX-License-Identifier: AGPL-3.0-only
use crate::{
    DeployResult, api,
    config::{Config, origin},
    crypto, dataplane, store, tls,
};
use clap::{Parser, Subcommand, ValueEnum};
use std::{
    fs::{self, OpenOptions},
    net::SocketAddr,
    path::{Path, PathBuf},
    time::Duration,
};

#[derive(Parser)]
#[command(version, about = "Onexus HTTPS 控制面与独立 STUN 协调器")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}
#[derive(Subcommand)]
enum Command {
    /// 初始化私有目录、TLS 证书、配置与一次性注册邀请码。
    Init {
        #[arg(long, default_value = "onexus-data")]
        data_dir: PathBuf,
        #[arg(long)]
        url: String,
        #[arg(long, default_value = "0.0.0.0:8443")]
        bind: SocketAddr,
        #[arg(long, requires = "tls_key")]
        tls_cert: Option<PathBuf>,
        #[arg(long, requires = "tls_cert")]
        tls_key: Option<PathBuf>,
        #[arg(long, value_enum, default_value = "invite")]
        registration: Registration,
    },
    /// 运行 HTTPS 服务；coordinator 模式只启动 UDP，不读取账号配置。
    Serve {
        #[arg(long, value_enum, default_value = "self-hosted")]
        mode: Mode,
        #[arg(long, default_value = "onexus-data/config.json")]
        config: PathBuf,
        #[arg(long, default_value = "0.0.0.0:3478")]
        udp_bind: SocketAddr,
    },
    /// 显示部署 URL 与叶证书 DER SHA-256 指纹。
    Credentials {
        #[arg(long, default_value = "onexus-data/config.json")]
        config: PathBuf,
    },
}
#[derive(Clone, ValueEnum)]
enum Mode {
    SelfHosted,
    Coordinator,
}
#[derive(Clone, ValueEnum)]
enum Registration {
    Invite,
    Open,
    Closed,
}
pub async fn run() -> DeployResult<()> {
    let _ = rustls::crypto::ring::default_provider().install_default();
    match Cli::parse().command {
        Command::Init {
            data_dir,
            url,
            bind,
            tls_cert,
            tls_key,
            registration,
        } => {
            init(
                &data_dir,
                &url,
                bind,
                tls_cert.as_deref().zip(tls_key.as_deref()),
                registration,
            )
            .await
        }
        Command::Serve {
            mode: Mode::Coordinator,
            udp_bind,
            ..
        } => dataplane::serve(udp_bind).await,
        Command::Serve { config, .. } => serve(Config::load(&config)?).await,
        Command::Credentials { config } => credentials(&Config::load(&config)?),
    }
}
fn credentials(config: &Config) -> DeployResult<()> {
    println!("服务器 URL: {}", config.https_origin);
    println!(
        "证书 DER SHA-256: {}",
        tls::fingerprint(Path::new(&config.tls_cert))?
    );
    Ok(())
}
async fn init(
    dir: &Path,
    url: &str,
    bind: SocketAddr,
    existing: Option<(&Path, &Path)>,
    registration: Registration,
) -> DeployResult<()> {
    let origin = origin(url)?;
    if [
        "config.json",
        "tls-cert.pem",
        "tls-key.pem",
        "onexus.sqlite3",
        "registration-invite.txt",
    ]
    .iter()
    .any(|name| dir.join(name).exists())
    {
        return Err("状态目录已初始化；为保护已有证书与配置，初始化已停止".into());
    }
    tls::private_directory(dir)?;
    let dir = fs::canonicalize(dir)?;
    let cert = dir.join("tls-cert.pem");
    let key = dir.join("tls-key.pem");
    let parsed = url::Url::parse(&origin)?;
    let host = match parsed.host().ok_or("服务器缺少 host")? {
        url::Host::Domain(d) => d.to_owned(),
        url::Host::Ipv4(ip) => ip.to_string(),
        url::Host::Ipv6(ip) => ip.to_string(),
    };
    tls::prepare(&cert, &key, host, existing).await?;
    let mut hashes = Vec::new();
    let mode = match registration {
        Registration::Invite => {
            let invite = crypto::token("")?;
            hashes.push(crypto::digest(invite.as_bytes()));
            tls::private_file(
                &dir.join("registration-invite.txt"),
                format!("{invite}\n").as_bytes(),
            )?;
            "invite"
        }
        Registration::Open => "open",
        Registration::Closed => "closed",
    };
    let config = Config {
        https_origin: origin,
        https_bind: bind,
        tls_cert: cert.to_string_lossy().into_owned(),
        tls_key: key.to_string_lossy().into_owned(),
        database: dir.join("onexus.sqlite3").to_string_lossy().into_owned(),
        registration_mode: mode.into(),
        invite_hashes: hashes,
        allowed_origins: Vec::new(),
        stun_endpoints: Vec::new(),
    };
    config.validate()?;
    tls::private_file(
        &dir.join("config.json"),
        &serde_json::to_vec_pretty(&config)?,
    )?;
    let pool = store::open(&config).await?;
    pool.close().await;
    credentials(&config)?;
    println!("私有配置: {}", dir.join("config.json").display());
    if mode == "invite" {
        println!("一次性注册邀请码已保存到私有目录 registration-invite.txt。");
    }
    Ok(())
}
async fn serve(config: Config) -> DeployResult<()> {
    tls::check_private(Path::new(&config.tls_key))?;
    if let Some(parent) = Path::new(&config.database).parent() {
        tls::check_private(parent)?;
    }
    let lock_path = PathBuf::from(format!("{}.lock", config.database));
    let lock = OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(lock_path)?;
    lock.try_lock()
        .map_err(|_| "已有 Onexus 进程正在使用此数据库")?;
    let parsed = url::Url::parse(&config.https_origin)?;
    let host = match parsed.host().ok_or("服务器缺少 host")? {
        url::Host::Domain(d) => d.to_owned(),
        url::Host::Ipv4(ip) => ip.to_string(),
        url::Host::Ipv6(ip) => ip.to_string(),
    };
    tls::validate_identity(&fs::read(&config.tls_cert)?, &host)?;
    let tls =
        axum_server::tls_rustls::RustlsConfig::from_pem_file(&config.tls_cert, &config.tls_key)
            .await?;
    let pool = store::open(&config).await?;
    let app = api::router(pool.clone(), config.clone());
    let maintenance_pool = pool.clone();
    let maintenance = tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_secs(5));
        loop {
            tick.tick().await;
            let Ok(mut tx) = maintenance_pool.begin().await else {
                continue;
            };
            if store::maintain(&mut tx, crypto::now()).await.is_ok() {
                let _ = tx.commit().await;
            }
        }
    });
    let handle = axum_server::Handle::new();
    let signal_handle = handle.clone();
    let signal = tokio::spawn(async move {
        let _ = tokio::signal::ctrl_c().await;
        signal_handle.graceful_shutdown(Some(Duration::from_secs(5)));
    });
    println!(
        "HTTPS 控制面已启动: {}；relay 未实现且未启用。",
        config.https_origin
    );
    let mut server = axum_server::bind_rustls(config.https_bind, tls)
        .handle(handle)
        .first_request_timeout(Duration::from_secs(10));
    server
        .http_builder()
        .http1()
        .header_read_timeout(Duration::from_secs(10))
        .max_headers(64);
    server
        .http_builder()
        .http2()
        .max_concurrent_streams(64)
        .max_header_list_size(16384);
    let result = server
        .serve(app.into_make_service_with_connect_info::<SocketAddr>())
        .await;
    maintenance.abort();
    signal.abort();
    pool.close().await;
    drop(lock);
    result?;
    Ok(())
}
