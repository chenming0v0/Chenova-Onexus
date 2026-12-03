// SPDX-License-Identifier: AGPL-3.0-only
use dialoguer::{Confirm, Input, Password, Select, theme::ColorfulTheme};
use onexus_server::{DeployResult, cli, config::Config, relay::config::RelayConfig};
use std::{net::Ipv4Addr, path::PathBuf};

pub async fn run() -> DeployResult<()> {
    let theme = ColorfulTheme::default();
    println!("辰·枢纽部署向导 · HTTPS + 标准TURN");
    let mode = Select::with_theme(&theme)
        .with_prompt("部署方式")
        .items(["自建全家桶 / 检查已有部署", "Cloudflare两段部署命令与配置"])
        .default(0)
        .interact()?;
    if mode == 1 {
        return super::cloudflare::run();
    }
    let dir: String = Input::with_theme(&theme)
        .with_prompt("私有状态目录")
        .default("onexus-data".into())
        .interact_text()?;
    let dir = PathBuf::from(dir);
    let path = dir.join("config.json");
    let mut config = if path.exists() {
        let config = Config::load(&path)?;
        println!("发现已有配置，继续使用保存的证书和账号数据库。");
        cli::credentials(&config)?;
        config
    } else {
        if dir.exists() && std::fs::read_dir(&dir)?.next().is_some() {
            return Err(
                "目录存在未完成部署或其他文件，请选择新目录，或恢复已有config.json后重试".into(),
            );
        }
        let url: String = Input::with_theme(&theme)
            .with_prompt("服务器HTTPS地址（域名或IP，可含端口）")
            .validate_with(|v: &String| {
                onexus_server::config::origin(v)
                    .map(|_| ())
                    .map_err(|e| e.to_string())
            })
            .interact_text()?;
        let ip: Ipv4Addr = Input::with_theme(&theme)
            .with_prompt("TURN公网IPv4（NAT部署填映射后的公网地址）")
            .validate_with(|v: &Ipv4Addr| {
                if onexus_server::relay::policy::public_v4(*v) {
                    Ok(())
                } else {
                    Err("请输入公网IPv4")
                }
            })
            .interact_text()?;
        let bind = Input::with_theme(&theme)
            .with_prompt("HTTPS监听地址")
            .default("0.0.0.0:8443".parse::<std::net::SocketAddr>()?)
            .interact_text()?;
        let relay = configure_relay(&theme, RelayConfig::new(ip))?;
        let ca = Confirm::with_theme(&theme)
            .wait_for_newline(true)
            .with_prompt("导入已有CA证书链与私钥？（否：自动生成自签名证书）")
            .default(false)
            .interact()?;
        let files = if ca {
            let cert: String = Input::with_theme(&theme)
                .with_prompt("证书链PEM路径")
                .interact_text()?;
            let key: String = Input::with_theme(&theme)
                .with_prompt("私钥PEM路径")
                .interact_text()?;
            Some((PathBuf::from(cert), PathBuf::from(key)))
        } else {
            None
        };
        cli::init(
            &dir,
            &url,
            bind,
            files.as_ref().map(|(c, k)| (c.as_path(), k.as_path())),
            cli::Registration::Invite,
            Some(relay),
        )
        .await?;
        Config::load(&path)?
    };
    let choice = Select::with_theme(&theme)
        .with_prompt("下一步")
        .items([
            "设置 / 核验首次账号并执行启动检查",
            "仅检查配置与监听端口",
            "启动HTTPS和中继（前台，Ctrl+C停止）",
            "显示URL和证书指纹并退出",
            "修改中继、注册模式与公开注册表",
        ])
        .default(0)
        .interact()?;
    match choice {
        0 => {
            let username: String = Input::with_theme(&theme)
                .with_prompt("本实例用户名")
                .interact_text()?;
            let password = Password::with_theme(&theme)
                .with_prompt("密码（10–128字符；新账号须含大写、小写、英文符号，不显示）")
                .with_confirmation("再次输入密码", "两次密码不一致")
                .interact()?;
            onexus_server::api::bootstrap_account(&config, &username, password).await?;
            println!("首次账号已设置或核验成功；密码不会写入配置或日志。");
            cli::check(&config).await?;
        }
        1 => cli::check(&config).await?,
        2 => return cli::serve(config).await,
        4 => {
            let old = config.relay.clone();
            let enabled = Confirm::with_theme(&theme)
                .wait_for_newline(true)
                .with_prompt("启用标准TURN中继？")
                .default(old.as_ref().is_some_and(|r| r.enabled))
                .interact()?;
            config.relay = if enabled {
                let ip = Input::with_theme(&theme)
                    .with_prompt("TURN公网IPv4")
                    .with_initial_text(
                        old.as_ref()
                            .map(|r| r.public_ip.to_string())
                            .unwrap_or_default(),
                    )
                    .interact_text()?;
                let mut relay = old.clone().unwrap_or_else(|| RelayConfig::new(ip));
                relay.enabled = true;
                relay.public_ip = ip;
                Some(configure_relay(&theme, relay)?)
            } else {
                None
            };
            if let Some(old) = old {
                config
                    .stun_endpoints
                    .retain(|e| e.host != old.public_ip.to_string() || e.port != old.bind.port());
            }
            if let Some(relay) = &config.relay {
                config
                    .stun_endpoints
                    .push(onexus_server::config::StunEndpoint {
                        host: relay.public_ip.to_string(),
                        port: relay.bind.port(),
                        transport: "udp".into(),
                    });
            }
            let modes = ["invite", "open", "closed"];
            let mode = Select::with_theme(&theme)
                .with_prompt("账号注册模式")
                .items(modes)
                .default(
                    modes
                        .iter()
                        .position(|m| *m == config.registration_mode)
                        .unwrap_or(0),
                )
                .interact()?;
            config.registration_mode = modes[mode].into();
            let registry: String = Input::with_theme(&theme)
                .with_prompt("导入注册表JSON文件（格式为items数组对象；留空保留）")
                .allow_empty(true)
                .interact_text()?;
            if !registry.is_empty() {
                #[derive(serde::Deserialize)]
                #[serde(deny_unknown_fields)]
                struct Registry {
                    items: Vec<onexus_server::relay::config::RegistryEntry>,
                }
                config.relay_registry =
                    serde_json::from_slice::<Registry>(&std::fs::read(registry)?)?.items;
            }
            cli::save_config(&path, &config).await?;
        }
        _ => cli::credentials(&config)?,
    }
    if let Some(relay) = config.relay.as_ref().filter(|r| r.enabled) {
        println!(
            "请开放HTTPS TCP {}、TURN UDP {}与UDP {}–{}；NAT需同端口映射到此主机。",
            config.https_bind.port(),
            relay.bind.port(),
            relay.min_port,
            relay.max_port
        );
    }
    println!(
        "重新运行向导可启动服务；无人值守使用 onexus-server serve --config {:?}",
        path
    );
    Ok(())
}

fn configure_relay(theme: &ColorfulTheme, mut relay: RelayConfig) -> DeployResult<RelayConfig> {
    relay.bind = Input::with_theme(theme)
        .with_prompt("TURN UDP监听地址")
        .default(relay.bind)
        .interact_text()?;
    relay.min_port = Input::with_theme(theme)
        .with_prompt("UDP分配端口起点")
        .default(relay.min_port)
        .interact_text()?;
    relay.max_port = Input::with_theme(theme)
        .with_prompt("UDP分配端口终点")
        .default(relay.max_port)
        .interact_text()?;
    relay.bytes_per_second = Input::with_theme(theme)
        .with_prompt("每设备双向字节/秒")
        .default(relay.bytes_per_second)
        .interact_text()?;
    relay.packets_per_second = Input::with_theme(theme)
        .with_prompt("每设备双向数据包/秒")
        .default(relay.packets_per_second)
        .interact_text()?;
    relay.validate()?;
    Ok(relay)
}
