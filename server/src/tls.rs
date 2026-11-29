// SPDX-License-Identifier: AGPL-3.0-only
use crate::{DeployResult, crypto};
use std::{
    fs::{self, File, OpenOptions},
    io::{BufReader, Write},
    path::Path,
};

pub fn private_directory(path: &Path) -> DeployResult<()> {
    fs::create_dir_all(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
    }
    #[cfg(windows)]
    {
        // 显式移除继承，只授予当前部署账户访问私有状态的权限。
        let user = std::process::Command::new("whoami").output()?;
        if !user.status.success() {
            return Err("无法识别 Windows 部署账户".into());
        }
        let user = String::from_utf8(user.stdout)?;
        let result = std::process::Command::new("icacls")
            .arg(path)
            .args([
                "/inheritance:r",
                "/grant:r",
                &format!("{}:(OI)(CI)F", user.trim()),
            ])
            .output()?;
        if !result.status.success() {
            return Err("无法设置 Windows 私有目录 ACL".into());
        }
    }
    Ok(())
}
pub fn private_file(path: &Path, bytes: &[u8]) -> DeployResult<()> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    Ok(())
}
pub fn check_private(path: &Path) -> DeployResult<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if fs::metadata(path)?.permissions().mode() & 0o077 != 0 {
            return Err("私钥或状态目录权限过宽，请设置目录 700、私钥 600".into());
        }
    }
    #[cfg(not(unix))]
    {
        let _ = fs::metadata(path)?;
    }
    Ok(())
}
pub fn fingerprint(path: &Path) -> DeployResult<String> {
    let mut reader = BufReader::new(File::open(path)?);
    let cert = rustls_pemfile::certs(&mut reader)
        .next()
        .ok_or("证书 PEM 没有叶证书")??;
    Ok(crypto::digest(cert.as_ref()))
}
pub async fn prepare(
    cert_path: &Path,
    key_path: &Path,
    host: String,
    existing: Option<(&Path, &Path)>,
) -> DeployResult<()> {
    if cert_path.exists() || key_path.exists() {
        return Err("已有证书或私钥不会覆盖，请选择新的状态目录".into());
    }
    let (cert, key) = if let Some((cert, key)) = existing {
        (fs::read(cert)?, fs::read(key)?)
    } else {
        let rcgen::CertifiedKey { cert, signing_key } =
            rcgen::generate_simple_self_signed(vec![host.clone()])?;
        (
            cert.pem().into_bytes(),
            signing_key.serialize_pem().into_bytes(),
        )
    };
    validate_identity(&cert, &host)?;
    axum_server::tls_rustls::RustlsConfig::from_pem(cert.clone(), key.clone()).await?;
    private_file(cert_path, &cert)?;
    private_file(key_path, &key)?;
    Ok(())
}

// 部署时检查 SAN、有效期、服务端用途与所提供证书链；客户端仍独立校验 CA 或 pin。
pub fn validate_identity(pem: &[u8], host: &str) -> DeployResult<()> {
    let certificates =
        rustls_pemfile::certs(&mut BufReader::new(pem)).collect::<Result<Vec<_>, _>>()?;
    let leaf = certificates.first().ok_or("证书链为空")?;
    let parsed = rustls::server::ParsedCertificate::try_from(leaf)?;
    let name = rustls::pki_types::ServerName::try_from(host.to_owned())?;
    rustls::client::verify_server_name(&parsed, &name)?;
    let mut roots = rustls::RootCertStore::empty();
    roots.add(certificates.last().ok_or("证书链为空")?.clone())?;
    rustls::client::verify_server_cert_signed_by_trust_anchor(
        &parsed,
        &roots,
        &certificates[1..],
        rustls::pki_types::UnixTime::now(),
        rustls::crypto::ring::default_provider()
            .signature_verification_algorithms
            .all,
    )?;
    Ok(())
}
