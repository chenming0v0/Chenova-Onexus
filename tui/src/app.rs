// SPDX-License-Identifier: AGPL-3.0-or-later

use crate::cert;
use onexus_core::config::{Config, Limits, ServerConfig, TicketConfig, TlsConfig};
use std::io::Write;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, PartialEq)]
pub enum Step {
    Welcome,
    Network,
    Done,
}

pub struct Wizard {
    pub step: Step,
    pub host: String,
    pub https_port: String,
    pub udp_port: String,
    pub focus: usize,
    pub output_dir: PathBuf,
    pub result: Option<DeployResult>,
    pub error: Option<String>,
}

pub struct DeployResult {
    pub url: String,
    pub fingerprint: String,
}

impl Wizard {
    pub fn new(output_dir: PathBuf) -> Self {
        Self {
            step: Step::Welcome,
            host: "127.0.0.1".into(),
            https_port: "443".into(),
            udp_port: "3478".into(),
            focus: 0,
            output_dir,
            result: None,
            error: None,
        }
    }

    pub fn current_input(&mut self) -> Option<&mut String> {
        match (self.step.clone(), self.focus) {
            (Step::Network, 0) => Some(&mut self.host),
            (Step::Network, 1) => Some(&mut self.https_port),
            (Step::Network, 2) => Some(&mut self.udp_port),
            _ => None,
        }
    }

    pub fn handle_char(&mut self, ch: char) {
        if let Some(input) = self.current_input() {
            if input.len() < 64 && (ch.is_ascii_graphic() || ch == '.' || ch == ':') {
                input.push(ch);
            }
        }
    }

    pub fn handle_backspace(&mut self) {
        if let Some(input) = self.current_input() {
            input.pop();
        }
    }

    pub fn handle_enter(&mut self) {
        match self.step {
            Step::Welcome => self.step = Step::Network,
            Step::Network => {
                if self.focus < 2 {
                    self.focus += 1;
                } else if let Err(error) = self.deploy() {
                    self.error = Some(error.to_string());
                }
            }
            Step::Done => {}
        }
    }

    fn deploy(&mut self) -> anyhow::Result<()> {
        let https_port: u16 = self
            .https_port
            .parse()
            .map_err(|_| anyhow::anyhow!("HTTPS 端口非法"))?;
        let udp_port: u16 = self
            .udp_port
            .parse()
            .map_err(|_| anyhow::anyhow!("UDP 端口非法"))?;
        std::fs::create_dir_all(&self.output_dir)?;
        let generated = cert::generate(&self.host)?;
        let cert_path = self.output_dir.join("cert.pem");
        let key_path = self.output_dir.join("key.pem");
        std::fs::write(&cert_path, &generated.cert_pem)?;
        std::fs::write(&key_path, &generated.key_pem)?;
        let secret = format!(
            "{}{}",
            uuid::Uuid::new_v4().simple(),
            uuid::Uuid::new_v4().simple()
        );
        let config = Config {
            server: ServerConfig {
                https_addr: format!("0.0.0.0:{https_port}"),
                udp_addr: format!("0.0.0.0:{udp_port}"),
            },
            tls: TlsConfig {
                cert_path: file_name(&cert_path),
                key_path: file_name(&key_path),
            },
            limits: Limits::default(),
            ticket: TicketConfig { secret },
        };
        let config_path = self.output_dir.join("config.toml");
        let mut file = std::fs::File::create(&config_path)?;
        file.write_all(config.to_toml().as_bytes())?;
        self.result = Some(DeployResult {
            url: format!("https://{}:{https_port}", self.host),
            fingerprint: generated.fingerprint,
        });
        self.step = Step::Done;
        Ok(())
    }
}

fn file_name(path: &Path) -> String {
    path.file_name()
        .map(|name| name.to_string_lossy().to_string())
        .unwrap_or_default()
}

/// 非交互模式：直接按参数生成并打印两项凭证
pub fn deploy_noninteractive(
    output_dir: PathBuf,
    host: &str,
    https_port: u16,
    udp_port: u16,
) -> anyhow::Result<()> {
    let mut wizard = Wizard::new(output_dir);
    wizard.host = host.to_string();
    wizard.https_port = https_port.to_string();
    wizard.udp_port = udp_port.to_string();
    wizard.focus = 2;
    wizard.step = Step::Network;
    wizard.handle_enter();
    match &wizard.result {
        Some(result) => {
            println!("服务器 URL：{}", result.url);
            println!("证书指纹：SHA256:{}", result.fingerprint);
            Ok(())
        }
        None => Err(anyhow::anyhow!(
            "部署失败：{}",
            wizard.error.as_deref().unwrap_or("未知错误")
        )),
    }
}
