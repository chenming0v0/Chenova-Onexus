// SPDX-License-Identifier: AGPL-3.0-only
use crate::{
    DeployResult, api,
    config::{Config, origin},
    crypto, dataplane, punch, relay, store, tls,
};
use clap::{Parser, Subcommand, ValueEnum};
use std::{
    fs::{self, OpenOptions},
    net::SocketAddr,
    path::{Path, PathBuf},
    time::Duration,
};

#[derive(Parser)]
#[command(version, about = "Onexus HTTPS 控制面、标准 TURN 与 STUN")]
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
        #[arg(long, conflicts_with = "no_relay")]
        relay_ip: Option<std::net::Ipv4Addr>,
        #[arg(long)]
        no_relay: bool,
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
    /// 检查配置、证书、数据库锁及监听端口；不启动服务。
    Check {
        #[arg(long, default_value = "onexus-data/config.json")]
        config: PathBuf,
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
pub enum Registration {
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
            relay_ip,
            no_relay,
        } => {
            let relay = if no_relay {
                None
            } else {
                let ip = relay_ip
                    .or_else(|| url::Url::parse(&url).ok()?.host_str()?.parse().ok())
                    .ok_or("默认TURN需要 --relay-ip 公网IPv4；只运行控制面请显式使用 --no-relay")?;
                Some(relay::config::RelayConfig::new(ip))
            };
            init(
                &data_dir,
                &url,
                bind,
                tls_cert.as_deref().zip(tls_key.as_deref()),
                registration,
                relay,
            )
            .await
        }
        Command::Serve {
            mode: Mode::Coordinator,
            udp_bind,
            ..
        } => dataplane::serve(udp_bind).await,
        Command::Serve { config, .. } => serve(Config::load(&config)?).await,
        Command::Check { config } => check(&Config::load(&config)?).await,
        Command::Credentials { config } => credentials(&Config::load(&config)?),
    }
}
pub fn credentials(config: &Config) -> DeployResult<()> {
    println!("服务器 URL: {}", config.https_origin);
    println!(
        "证书 DER SHA-256: {}",
        tls::fingerprint(Path::new(&config.tls_cert))?
    );
    Ok(())
}
pub async fn init(
    dir: &Path,
    url: &str,
    bind: SocketAddr,
    existing: Option<(&Path, &Path)>,
    registration: Registration,
    relay: Option<relay::config::RelayConfig>,
) -> DeployResult<()> {
    let origin = origin(url)?;
    if let Some(r) = &relay {
        r.validate()?;
    }
    if dir.exists() && fs::read_dir(dir)?.next().is_some() {
        return Err("状态目录非空；请运行交互向导继续已有部署".into());
    }
    tls::private_directory(dir)?;
    let dir = fs::canonicalize(dir)?;
    let stage = dir.with_file_name(format!(".onexus-init-{}", crypto::id()?));
    tls::private_directory(&stage)?;
    let result = initialize_stage(&stage, &dir, &origin, bind, existing, registration, relay).await;
    let config = match result {
        Ok(config) => config,
        Err(error) => {
            // 仅清理本次随机创建且尚未公开的暂存目录，目标状态目录仍为空可重试。
            let _ = fs::remove_dir_all(&stage);
            return Err(error);
        }
    };
    fs::remove_dir(&dir)?;
    fs::rename(&stage, &dir)?;
    credentials(&config)?;
    println!("私有配置: {}", dir.join("config.json").display());
    if config.registration_mode == "invite" {
        println!("一次性注册邀请码已保存到私有目录 registration-invite.txt。");
    }
    Ok(())
}
async fn initialize_stage(
    stage: &Path,
    dir: &Path,
    origin: &str,
    bind: SocketAddr,
    existing: Option<(&Path, &Path)>,
    registration: Registration,
    relay: Option<relay::config::RelayConfig>,
) -> DeployResult<Config> {
    let cert = dir.join("tls-cert.pem");
    let key = dir.join("tls-key.pem");
    let parsed = url::Url::parse(&origin)?;
    let host = match parsed.host().ok_or("服务器缺少 host")? {
        url::Host::Domain(d) => d.to_owned(),
        url::Host::Ipv4(ip) => ip.to_string(),
        url::Host::Ipv6(ip) => ip.to_string(),
    };
    tls::prepare(
        &stage.join("tls-cert.pem"),
        &stage.join("tls-key.pem"),
        host,
        existing,
    )
    .await?;
    let mut hashes = Vec::new();
    let mode = match registration {
        Registration::Invite => {
            let invite = crypto::token("")?;
            hashes.push(crypto::digest(invite.as_bytes()));
            tls::private_file(
                &stage.join("registration-invite.txt"),
                format!("{invite}\n").as_bytes(),
            )?;
            "invite"
        }
        Registration::Open => "open",
        Registration::Closed => "closed",
    };
    let config = Config {
        https_origin: origin.into(),
        https_bind: bind,
        tls_cert: cert.to_string_lossy().into_owned(),
        tls_key: key.to_string_lossy().into_owned(),
        database: dir.join("onexus.sqlite3").to_string_lossy().into_owned(),
        d1: None,
        registration_mode: mode.into(),
        invite_hashes: hashes,
        allowed_origins: Vec::new(),
        stun_endpoints: relay
            .as_ref()
            .map(|r| {
                vec![crate::config::StunEndpoint {
                    host: r.public_ip.to_string(),
                    port: r.bind.port(),
                    transport: "udp".into(),
                }]
            })
            .unwrap_or_default(),
        relay,
        relay_registry: Vec::new(),
        punch_bind: None,
        punch_ticket_secret: None,
        punch_public_endpoints: Vec::new(),
        trusted_proxies: Vec::new(),
    };
    config.validate()?;
    let mut staged = config.clone();
    staged.database = stage.join("onexus.sqlite3").to_string_lossy().into_owned();
    let pool = store::open(&staged).await?;
    pool.close().await;
    tls::private_file(
        &stage.join("config.json"),
        &serde_json::to_vec_pretty(&config)?,
    )?;
    Ok(config)
}
pub async fn serve(config: Config) -> DeployResult<()> {
    config.validate()?;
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
    let punch_listener = match (config.punch_bind, config.punch_ticket_secret.as_deref()) {
        (Some(bind), Some(secret)) => {
            Some(punch::Listener::bind(bind, secret, config.punch_public_endpoints.clone()).await?)
        }
        _ => None,
    };
    let punch_address = punch_listener
        .as_ref()
        .map(|p| p.local_addr())
        .transpose()?;
    let pool = store::open(&config).await?;
    let persistence = match &config.d1 {
        Some(d1) => Some(crate::d1::Persistence::start(&pool, d1, &config.invite_hashes).await?),
        None => None,
    };
    let relay_runtime = match config.relay.as_ref().filter(|r| r.enabled) {
        Some(r) => Some(relay::Runtime::start(r.clone(), &config.database).await?),
        None => None,
    };
    let relay_task = relay_runtime.as_ref().map(|relay| {
        let relay = relay.clone();
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(Duration::from_millis(250));
            loop {
                tick.tick().await;
                relay.reconcile().await;
            }
        })
    });
    let punch_task = punch_listener.map(|listener| {
        tokio::spawn(async move {
            if let Err(error) = listener.serve().await {
                log::error!("打洞数据面退出: {error}");
            }
        })
    });
    let app = api::router_with_persistence(
        pool.clone(),
        config.clone(),
        relay_runtime.clone(),
        persistence.clone(),
    );
    let handle = axum_server::Handle::new();
    let maintenance_handle = handle.clone();
    let maintenance_persistence = persistence.clone();
    let maintenance_pool = pool.clone();
    let maintenance = tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_secs(5));
        let mut ticks = 0u64;
        loop {
            tick.tick().await;
            ticks += 1;
            if maintenance_persistence
                .as_ref()
                .is_some_and(|p| !p.healthy())
            {
                let Some(persistence) = maintenance_persistence.as_ref() else {
                    continue;
                };
                match maintenance_pool.acquire().await {
                    Ok(mut conn) => match persistence.recover(&mut conn).await {
                        Ok(true) => {}
                        Ok(false) => {
                            maintenance_handle.graceful_shutdown(Some(Duration::from_secs(5)));
                            break;
                        }
                        Err(error) => {
                            log::warn!("D1 状态恢复暂未完成，稍后重试: {error}");
                        }
                    },
                    Err(error) => {
                        log::warn!("获取本地连接以恢复 D1 状态失败: {error}");
                    }
                }
                continue;
            }
            let Ok(mut tx) = maintenance_pool.begin().await else {
                continue;
            };
            let maintained = store::maintain(&mut tx, crypto::now()).await.is_ok();
            let purged = if maintained && ticks.is_multiple_of(120) {
                store::purge_persistent(&mut tx, crypto::now())
                    .await
                    .is_ok()
            } else {
                maintained
            };
            if purged {
                let _ = crate::d1::commit(tx, maintenance_persistence.as_deref()).await;
            }
        }
    });
    let signal_handle = handle.clone();
    let signal = tokio::spawn(async move {
        #[cfg(unix)]
        {
            let mut terminate =
                tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
                    .expect("注册 SIGTERM");
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {},
                _ = terminate.recv() => {},
            }
        }
        #[cfg(not(unix))]
        let _ = tokio::signal::ctrl_c().await;
        signal_handle.graceful_shutdown(Some(Duration::from_secs(5)));
    });
    println!(
        "HTTPS 控制面已启动: {}；TURN: {}；打洞: {}",
        config.https_origin,
        if relay_runtime.is_some() {
            "已启用"
        } else {
            "关闭"
        },
        match punch_address {
            Some(bind) => format!("已启用 {bind}"),
            None => "关闭".into(),
        }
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
    if let Some(task) = punch_task {
        task.abort();
        let _ = task.await;
    }
    if let Some(task) = relay_task {
        task.abort();
        let _ = task.await;
    }
    if let Some(relay) = relay_runtime {
        relay.close().await;
    }
    pool.close().await;
    drop(lock);
    result?;
    if persistence.as_ref().is_some_and(|p| !p.healthy()) {
        return Err("D1 提交状态不确定，服务已停止；重启后恢复".into());
    }
    Ok(())
}

pub async fn check(config: &Config) -> DeployResult<()> {
    config.validate()?;
    tls::check_private(Path::new(&config.tls_key))?;
    let parsed = url::Url::parse(&config.https_origin)?;
    let host = match parsed.host().ok_or("缺少主机名")? {
        url::Host::Domain(d) => d.to_owned(),
        url::Host::Ipv4(ip) => ip.to_string(),
        url::Host::Ipv6(ip) => ip.to_string(),
    };
    tls::validate_identity(&fs::read(&config.tls_cert)?, &host)?;
    axum_server::tls_rustls::RustlsConfig::from_pem_file(&config.tls_cert, &config.tls_key).await?;
    let lock = OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(format!("{}.lock", config.database))?;
    lock.try_lock()
        .map_err(|_| "服务正在运行，请停止服务后检查部署端口")?;
    let _https = tokio::net::TcpListener::bind(config.https_bind).await?;
    // 所有监听同时持有到检查结束，避免逐个释放后漏过相互冲突。
    let mut listeners = Vec::new();
    if let Some(relay) = config.relay.as_ref().filter(|r| r.enabled) {
        listeners.push(tokio::net::UdpSocket::bind(relay.bind).await?);
        listeners.push(
            tokio::net::UdpSocket::bind(SocketAddr::new(relay.bind.ip(), relay.min_port)).await?,
        );
    }
    if let Some(bind) = config.punch_bind {
        listeners.push(tokio::net::UdpSocket::bind(bind).await?);
    }
    credentials(config)?;
    println!("配置、证书、数据库独占锁和本机监听端口检查通过；公网UDP可达性由云端标准客户端验证。");
    Ok(())
}

// 保存前先完整核验，独占数据库期间备份并原子替换配置。
pub async fn save_config(path: &Path, config: &Config) -> DeployResult<()> {
    check(config).await?;
    let lock = OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(format!("{}.lock", config.database))?;
    lock.try_lock().map_err(|_| "请停止服务后修改部署配置")?;
    let id = crypto::id()?;
    let backup = path.with_extension(format!("json.backup-{id}"));
    tls::private_file(&backup, &fs::read(path)?)?;
    let next = path.with_extension(format!("json.new-{id}"));
    tls::private_file(&next, &serde_json::to_vec_pretty(config)?)?;
    fs::rename(&next, path)?;
    println!("配置已保存；原配置备份：{}", backup.display());
    Ok(())
}
