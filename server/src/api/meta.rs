// SPDX-License-Identifier: AGPL-3.0-only
use crate::{VERSION, config::Config, error::ApiResult};
use serde_json::{Value, json};
use sqlx::SqliteConnection;
pub async fn capabilities(
    db: &mut SqliteConnection,
    config: &Config,
    now: i64,
) -> ApiResult<Value> {
    let instance: String = sqlx::query_scalar("SELECT instance_id FROM instance WHERE singleton=1")
        .fetch_one(db)
        .await?;
    Ok(
        json!({"api_version":"v0","contract_version":VERSION,"server_instance_id":instance,"implementation":"rust_server","deployment_mode":"self_hosted","registration_mode":config.registration_mode,"server_time":now,
        "features":{"accounts":true,"devices":true,"signaling_mailbox":true,"punch":config.punch_bind.is_some(),"relay":config.relay.as_ref().is_some_and(|r|r.enabled),"admin":false,"e2ee_handshake":false,"media":false},
        "wire_versions":["ornova/0.2"],"stun_endpoints":config.stun_endpoints,
        "limits":{"max_request_body_bytes":16384,"max_page_size":50,"max_devices_per_account":10,"max_candidates_per_device":8,"max_pending_sessions_per_device":10,"max_mailbox_events_per_device":128,
        "account_token_ttl_seconds":86400,"device_token_ttl_seconds":2592000,"challenge_ttl_seconds":60,"lease_ttl_seconds":90,"heartbeat_after_seconds":30,
        "pending_session_ttl_seconds":60,"accepted_session_ttl_seconds":120,"media_lease_ttl_seconds":120,"media_lease_renew_after_seconds":30,"media_session_max_seconds":28800,"admission_ttl_seconds":60,"mailbox_retention_seconds":300,"terminal_session_retention_seconds":300,
        "list_cursor_ttl_seconds":300,"poll_after_ms":2000,"listen_window_seconds":120,"idempotency_ttl_seconds":600,"punch_ticket_ttl_seconds":30,"relay_allocation_ttl_seconds":60}}),
    )
}
