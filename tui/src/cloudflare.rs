// SPDX-License-Identifier: AGPL-3.0-only
use dialoguer::{Input, Select, theme::ColorfulTheme};
use onexus_server::{DeployResult, config::origin, tls};
use serde_json::json;
use std::path::{Path, PathBuf};

fn name(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 58
        && value
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}
fn quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', "'\\''"))
}
pub fn run() -> DeployResult<()> {
    let theme = ColorfulTheme::default();
    let project: String = Input::with_theme(&theme)
        .with_prompt("CF项目名")
        .default("onexus-control2".into())
        .validate_with(|s: &String| {
            if name(s) {
                Ok(())
            } else {
                Err("使用小写字母、数字与短横线")
            }
        })
        .interact_text()?;
    let phase = Select::with_theme(&theme)
        .with_prompt("当前阶段")
        .items([
            "第一段：创建D1与KV资源",
            "第二段：填写真实资源ID并生成部署文件",
        ])
        .default(0)
        .interact()?;
    if phase == 0 {
        println!("在已授权的GitHub云端环境中，进入cf-edge目录，执行以下命令：");
        println!(
            "npm ci\nnpx --no-install wrangler d1 create {}\nnpx --no-install wrangler kv namespace create PUBLIC_CONFIG\nnpx --no-install wrangler pages project create {} --production-branch main2",
            quote(&project),
            quote(&project)
        );
        println!(
            "保存返回的D1 database_id及KV id，再运行本向导第二段。CF凭据使用云端环境的CLOUDFLARE_API_TOKEN，不填入配置文件。"
        );
        return Ok(());
    }
    let source: String = Input::with_theme(&theme)
        .with_prompt("CF源码包cf-edge目录")
        .default("cf-edge".into())
        .interact_text()?;
    let source = std::fs::canonicalize(source)?;
    let main = source.join("src/index.ts");
    if !main.is_file() || !source.join("migrations").is_dir() {
        return Err("所选目录缺少CF源码或迁移".into());
    }
    let api: String = Input::with_theme(&theme)
        .with_prompt("实际Worker HTTPS域名")
        .validate_with(|s: &String| origin(s).map(|_| ()).map_err(|e| e.to_string()))
        .interact_text()?;
    let api = origin(&api)?;
    let parsed = url::Url::parse(&api)?;
    if !matches!(parsed.host(), Some(url::Host::Domain(_))) || parsed.port().is_some() {
        return Err("Worker custom_domain需要实际域名且不能带端口".into());
    }
    let pages: String = Input::with_theme(&theme)
        .with_prompt("实际Pages HTTPS origin（用于CORS）")
        .validate_with(|s: &String| origin(s).map(|_| ()).map_err(|e| e.to_string()))
        .interact_text()?;
    let d1: String = Input::with_theme(&theme)
        .with_prompt("D1 database_id")
        .validate_with(|s: &String| {
            if uuid(s) {
                Ok(())
            } else {
                Err("请输入真实UUID，禁止全零占位")
            }
        })
        .interact_text()?;
    let kv: String = Input::with_theme(&theme)
        .with_prompt("KV namespace id")
        .validate_with(|s: &String| {
            if s.len() == 32
                && s.bytes().all(|b| b.is_ascii_hexdigit())
                && s.bytes().any(|b| b != b'0')
            {
                Ok(())
            } else {
                Err("请输入32位非全零十六进制ID")
            }
        })
        .interact_text()?;
    let dir: String = Input::with_theme(&theme)
        .with_prompt("输出私有配置目录（文件已存在会停止）")
        .default("onexus-cf-plan".into())
        .interact_text()?;
    let dir = PathBuf::from(dir);
    if dir.exists() && std::fs::read_dir(&dir)?.next().is_some() {
        return Err("输出目录非空，请选新目录以保留已有部署文件".into());
    }
    tls::private_directory(&dir)?;
    let dir = std::fs::canonicalize(dir)?;
    for name in ["src", "migrations"] {
        copy_tree(&source.join(name), &dir.join("cf-edge").join(name))?;
    }
    for name in ["package.json", "package-lock.json", "NOTICE"] {
        std::fs::copy(source.join(name), dir.join("cf-edge").join(name))?;
    }
    let root = source.parent().ok_or("源码目录缺少父目录")?;
    copy_tree(&root.join("webui"), &dir.join("webui"))?;
    for name in ["openapi.yaml", "LICENSE"] {
        std::fs::copy(root.join(name), dir.join(name))?;
    }
    let config = dir.join("wrangler.json");
    let content = json!({"name":project,"main":"cf-edge/src/index.ts","compatibility_date":"2026-11-27","compatibility_flags":["nodejs_compat"],"workers_dev":false,"preview_urls":false,
        "env":{"control2":{"name":project,"routes":[{"pattern":parsed.host_str(),"custom_domain":true}],
        "vars":{"PUBLIC_ORIGIN":api,"REGISTRATION_MODE":"open","CORS_ORIGINS":origin(&pages)?,"DEPLOYMENT_MODE":"public"},
        "d1_databases":[{"binding":"DB","database_name":project,"database_id":d1,"migrations_dir":"cf-edge/migrations"}],
        "kv_namespaces":[{"binding":"PUBLIC_CONFIG","id":kv}],"triggers":{"crons":["*/5 * * * *"]}}}});
    tls::private_file(&config, &serde_json::to_vec_pretty(&content)?)?;
    tls::private_file(&dir.join("relay-registry.json"), b"{\"items\":[]}\n")?;
    let commands = format!(
        "#!/usr/bin/env bash\nset -euo pipefail\n# 在已授权GitHub云端执行；所有路径相对本脚本，可整体搬迁。\ncd \"$(dirname \"$0\")/cf-edge\"\nnpm ci\nnpx --no-install wrangler deploy --config ../wrangler.json --env control2 --dry-run\nnpx --no-install wrangler d1 migrations apply DB --config ../wrangler.json --env control2 --remote\nnpx --no-install wrangler kv key put relay_registry --path ../relay-registry.json --binding PUBLIC_CONFIG --config ../wrangler.json --env control2 --remote\nnpx --no-install wrangler deploy --config ../wrangler.json --env control2\nnpx --no-install wrangler pages deploy ../webui --project-name {} --branch main2\n",
        quote(&project)
    );
    tls::private_file(&dir.join("deploy.sh"), commands.as_bytes())?;
    println!(
        "已生成配置与可审查命令：{}。尚未执行任何远程部署。",
        dir.display()
    );
    println!(
        "该配置明确开放首次注册；用WebUI创建账号后可改为closed再部署。CF仅信令，registry条目始终未校验；VPS运行自建向导后再填真实中继条目。"
    );
    Ok(())
}
fn uuid(s: &str) -> bool {
    s.len() == 36
        && s.bytes().enumerate().all(|(i, b)| {
            if [8, 13, 18, 23].contains(&i) {
                b == b'-'
            } else {
                b.is_ascii_hexdigit()
            }
        })
        && s.bytes().any(|b| b != b'0' && b != b'-')
}

fn copy_tree(from: &Path, to: &Path) -> DeployResult<()> {
    std::fs::create_dir_all(to)?;
    for entry in std::fs::read_dir(from)? {
        let entry = entry?;
        let kind = entry.file_type()?;
        let name = entry.file_name();
        if name.to_string_lossy().starts_with('.') || name == "node_modules" || name == "generated"
        {
            continue;
        }
        if kind.is_dir() {
            copy_tree(&entry.path(), &to.join(name))?;
        } else if kind.is_file() {
            std::fs::copy(entry.path(), to.join(name))?;
        }
    }
    Ok(())
}
