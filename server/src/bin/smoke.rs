// SPDX-License-Identifier: AGPL-3.0-or-later

//! Onexus server 真实 HTTPS 冒烟：
//! 注册两台设备 → 上报候选 → 寻址 → 建会话 → 账号注册/登录/绑定设备。
//!
//! 用法：
//!   onexus-smoke --base-url https://127.0.0.1:47991

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use rand::RngCore;
use serde_json::json;
use sha2::{Digest, Sha256};

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let mut base_url = "https://127.0.0.1:47991".to_string();
    let mut args = std::env::args().skip(1);
    while let Some(flag) = args.next() {
        match flag.as_str() {
            "--base-url" => {
                base_url = args
                    .next()
                    .ok_or_else(|| anyhow::anyhow!("缺少 --base-url 参数"))?
            }
            other => anyhow::bail!("未知参数: {other}"),
        }
    }
    let client = reqwest::Client::builder()
        .danger_accept_invalid_certs(true)
        .timeout(std::time::Duration::from_secs(10))
        .build()?;

    let (id_a, pub_a) = device_identity();
    let (id_b, pub_b) = device_identity();
    println!("[smoke] 设备 A {id_a} / 设备 B {id_b}");

    let reg_a = register(&client, &base_url, &id_a, &pub_a, "smoke-a", 41001).await?;
    println!("[smoke] A 注册成功，ticket 长度 {}", reg_a.0.len());
    let reg_b = register(&client, &base_url, &id_b, &pub_b, "smoke-b", 41002).await?;
    println!("[smoke] B 注册成功");

    let candidate = json!({"candidates":[{"type":"srflx","ip":"127.0.0.1","port":41001}]});
    let response = client
        .post(format!("{base_url}/v0/candidates"))
        .bearer_auth(&reg_a.0)
        .json(&candidate)
        .send()
        .await?;
    ensure_status("candidates", response.status(), &response.text().await?)?;
    println!("[smoke] A 候选上报成功");

    let candidate_b = json!({"candidates":[{"type":"srflx","ip":"127.0.0.1","port":41002}]});
    let response = client
        .post(format!("{base_url}/v0/candidates"))
        .bearer_auth(&reg_b.0)
        .json(&candidate_b)
        .send()
        .await?;
    ensure_status("candidates", response.status(), &response.text().await?)?;
    println!("[smoke] B 候选上报成功");

    let address = client
        .post(format!("{base_url}/v0/address"))
        .bearer_auth(&reg_a.0)
        .json(&json!({"target_device_id": id_b}))
        .send()
        .await?;
    let address_json: serde_json::Value = address.json().await?;
    if address_json["target"]["online"] != true {
        anyhow::bail!("B 应在线: {address_json}");
    }
    if address_json["target"]["candidates"]
        .as_array()
        .map(|items| items.is_empty())
        .unwrap_or(true)
    {
        anyhow::bail!("B 的候选为空: {address_json}");
    }
    println!("[smoke] 寻址成功: {address_json}");

    let session = client
        .post(format!("{base_url}/v0/session"))
        .bearer_auth(&reg_a.0)
        .json(&json!({
            "target_device_id": id_b,
            "local_candidates": [{"type":"srflx","ip":"127.0.0.1","port":41001}]
        }))
        .send()
        .await?;
    let session_json: serde_json::Value = session.json().await?;
    if session_json["session_id"]
        .as_str()
        .unwrap_or_default()
        .is_empty()
    {
        anyhow::bail!("session_id 缺失: {session_json}");
    }
    println!("[smoke] 会话登记成功: {session_json}");

    let username = format!("smoke_{}", uuid_like());
    let register_account = client
        .post(format!("{base_url}/v1/account/register"))
        .json(&json!({"username": username, "password": "smoke-password-123"}))
        .send()
        .await?;
    if register_account.status() != reqwest::StatusCode::CREATED {
        anyhow::bail!(
            "账号注册失败: {} {}",
            register_account.status(),
            register_account.text().await?
        );
    }
    let login = client
        .post(format!("{base_url}/v1/account/login"))
        .json(&json!({"username": username, "password": "smoke-password-123"}))
        .send()
        .await?;
    let login_json: serde_json::Value = login.json().await?;
    let token = login_json["session_token"]
        .as_str()
        .ok_or_else(|| anyhow::anyhow!("login 缺少 session_token: {login_json}"))?;
    println!("[smoke] 账号登录成功: {}", login_json["account_id"]);

    let bind = client
        .post(format!("{base_url}/v1/account/devices"))
        .bearer_auth(token)
        .json(&json!({"device_id": id_a}))
        .send()
        .await?;
    if bind.status() != reqwest::StatusCode::NO_CONTENT {
        anyhow::bail!("绑定设备失败: {} {}", bind.status(), bind.text().await?);
    }
    println!("[smoke] 绑定设备成功");

    println!("SMOKE OK");
    Ok(())
}

fn ensure_status(name: &str, status: reqwest::StatusCode, body: &str) -> anyhow::Result<()> {
    if !status.is_success() {
        anyhow::bail!("{name} 返回 {status}: {body}");
    }
    Ok(())
}

fn device_identity() -> (String, String) {
    let mut public = [0u8; 32];
    rand::rng().fill_bytes(&mut public);
    let digest = Sha256::digest(public);
    (hex::encode(&digest[..16]), STANDARD.encode(public))
}

fn uuid_like() -> String {
    let mut bytes = [0u8; 8];
    rand::rng().fill_bytes(&mut bytes);
    hex::encode(bytes)
}

async fn register(
    client: &reqwest::Client,
    base_url: &str,
    device_id: &str,
    public_b64: &str,
    name: &str,
    port: u16,
) -> anyhow::Result<(String, serde_json::Value)> {
    let response = client
        .post(format!("{base_url}/v0/register"))
        .json(&json!({
            "device_id": device_id,
            "ed25519_pub": public_b64,
            "name": name,
            "udp_port": port
        }))
        .send()
        .await?;
    let status = response.status();
    let text = response.text().await?;
    if !status.is_success() {
        anyhow::bail!("register 返回 {status}: {text}");
    }
    let json: serde_json::Value = serde_json::from_str(&text)?;
    let ticket = json["ticket"]
        .as_str()
        .ok_or_else(|| anyhow::anyhow!("register 缺少 ticket: {text}"))?
        .to_string();
    Ok((ticket, json))
}
