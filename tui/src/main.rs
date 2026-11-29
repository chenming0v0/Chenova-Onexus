// SPDX-License-Identifier: AGPL-3.0-only
mod cloudflare;
mod wizard;
#[tokio::main]
async fn main() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let result = if std::env::args_os().len() > 1 {
        onexus_server::cli::run().await
    } else {
        wizard::run().await
    };
    if let Err(error) = result {
        eprintln!("Onexus部署未完成：{error}");
        std::process::exit(1);
    }
}
