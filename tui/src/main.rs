// SPDX-License-Identifier: AGPL-3.0-only
#[tokio::main]
async fn main() {
    if let Err(error) = onexus_server::cli::run().await {
        eprintln!("Onexus setup: {error}");
        std::process::exit(1);
    }
}
