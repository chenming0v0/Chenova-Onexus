// SPDX-License-Identifier: AGPL-3.0-or-later

use serde::{Deserialize, Serialize};
use std::path::Path;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Config {
    #[serde(default)]
    pub server: ServerConfig,
    #[serde(default)]
    pub tls: TlsConfig,
    #[serde(default)]
    pub limits: Limits,
    #[serde(default)]
    pub ticket: TicketConfig,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServerConfig {
    pub https_addr: String,
    pub udp_addr: String,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            https_addr: "0.0.0.0:443".into(),
            udp_addr: "0.0.0.0:3478".into(),
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TlsConfig {
    pub cert_path: String,
    pub key_path: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Limits {
    pub register_per_min: u32,
    pub address_per_min: u32,
    pub session_per_min: u32,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            register_per_min: 6,
            address_per_min: 30,
            session_per_min: 12,
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TicketConfig {
    pub secret: String,
}

impl Config {
    pub fn load(path: impl AsRef<Path>) -> Result<Self, String> {
        let path = path.as_ref();
        let text = std::fs::read_to_string(path)
            .map_err(|error| format!("读取配置失败 {}: {error}", path.display()))?;
        let mut config: Self =
            toml::from_str(&text).map_err(|error| format!("配置解析失败: {error}"))?;
        let base = path.parent().unwrap_or_else(|| Path::new("."));
        config.tls.cert_path = resolve_path(base, &config.tls.cert_path);
        config.tls.key_path = resolve_path(base, &config.tls.key_path);
        Ok(config)
    }

    pub fn to_toml(&self) -> String {
        toml::to_string_pretty(self).unwrap_or_default()
    }
}

/// 相对路径按配置文件所在目录解析；绝对路径原样保留。
fn resolve_path(base: &Path, value: &str) -> String {
    if value.is_empty() {
        return String::new();
    }
    let path = Path::new(value);
    if path.is_absolute() {
        value.to_string()
    } else {
        base.join(path).to_string_lossy().into_owned()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("onexus-config-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    const SAMPLE_TOML: &str = r#"
[server]
https_addr = "0.0.0.0:443"
udp_addr = "0.0.0.0:3478"

[tls]
cert_path = "cert.pem"
key_path = "key.pem"
"#;

    #[test]
    fn 相对证书路径按配置文件目录解析() {
        let dir = temp_dir("relative");
        let config_path = dir.join("config.toml");
        std::fs::write(&config_path, SAMPLE_TOML).unwrap();
        let config = Config::load(&config_path).unwrap();
        assert_eq!(config.tls.cert_path, dir.join("cert.pem").to_string_lossy());
        assert_eq!(config.tls.key_path, dir.join("key.pem").to_string_lossy());
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn 绝对证书路径保持不变() {
        let dir = temp_dir("absolute");
        let config_path = dir.join("config.toml");
        let cert = dir.join("cert.pem");
        let cert_text = cert.display().to_string().replace('\\', "\\\\");
        let toml_text = SAMPLE_TOML.replace(
            "cert_path = \"cert.pem\"",
            &format!("cert_path = \"{cert_text}\""),
        );
        std::fs::write(&config_path, toml_text).unwrap();
        let config = Config::load(&config_path).unwrap();
        assert_eq!(config.tls.cert_path, cert.to_string_lossy());
        std::fs::remove_dir_all(&dir).ok();
    }
}
