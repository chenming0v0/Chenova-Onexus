// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use axum::{
    Router,
    body::to_bytes,
    extract::{Request, State},
    http::StatusCode,
    routing::post,
};
use sqlx::{Column, Row, sqlite::SqlitePoolOptions};
use std::sync::atomic::AtomicUsize;

struct Mock {
    pool: SqlitePool,
    calls: AtomicUsize,
    lose_response: AtomicBool,
    fail_revisions: AtomicBool,
    reject_updates: AtomicBool,
}
async fn query(State(mock): State<Arc<Mock>>, request: Request) -> (StatusCode, String) {
    assert_eq!(request.headers()["authorization"], "Bearer test-token");
    mock.calls.fetch_add(1, Ordering::SeqCst);
    let body: Value =
        serde_json::from_slice(&to_bytes(request.into_body(), 2_000_000).await.unwrap()).unwrap();
    let sql = body["sql"].as_str().unwrap();
    if sql.starts_with("SELECT revision") && mock.fail_revisions.load(Ordering::SeqCst) {
        return (StatusCode::SERVICE_UNAVAILABLE, "revision unavailable".into());
    }
    if sql.starts_with("UPDATE") && mock.reject_updates.load(Ordering::SeqCst) {
        return (StatusCode::SERVICE_UNAVAILABLE, "write rejected".into());
    }
    let mut query = sqlx::query(sql);
    for param in body["params"].as_array().unwrap() {
        query = query.bind(param.as_str().unwrap());
    }
    let rows = query.fetch_all(&mock.pool).await.unwrap();
    if sql.starts_with("UPDATE") && mock.lose_response.swap(false, Ordering::SeqCst) {
        return (StatusCode::SERVICE_UNAVAILABLE, "lost response".into());
    }
    let rows: Vec<Value> = rows
        .iter()
        .map(|row| {
            let mut obj = serde_json::Map::new();
            for column in row.columns() {
                obj.insert(
                    column.name().into(),
                    json!(row.get::<String, _>(column.name())),
                );
            }
            Value::Object(obj)
        })
        .collect();
    (
        StatusCode::OK,
        json!({"success":true,"result":[{"success":true,"results":rows}]}).to_string(),
    )
}
async fn mock() -> (Arc<Mock>, String, tokio::task::JoinHandle<()>) {
    let pool = SqlitePoolOptions::new()
        .max_connections(1)
        .connect("sqlite::memory:")
        .await
        .unwrap();
    sqlx::raw_sql(include_str!("../../../deploy/d1/schema.sql"))
        .execute(&pool)
        .await
        .unwrap();
    let state = Arc::new(Mock {
        pool,
        calls: AtomicUsize::new(0),
        lose_response: AtomicBool::new(false),
        fail_revisions: AtomicBool::new(false),
        reject_updates: AtomicBool::new(false),
    });
    let app = Router::new()
        .route("/query", post(query))
        .with_state(state.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/query", listener.local_addr().unwrap());
    let task = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    (state, url, task)
}
async fn local_pool() -> SqlitePool {
    let pool = SqlitePoolOptions::new()
        .max_connections(1)
        .connect("sqlite::memory:")
        .await
        .unwrap();
    for sql in [
        include_str!("../../migrations/0001_init.sql"),
        include_str!("../../migrations/0002_transport_identity.sql"),
        include_str!("../../migrations/0003_session_grant.sql"),
        include_str!("../../migrations/0004_media_lease.sql"),
        include_str!("../../migrations/0005_pairing_credentials.sql"),
        include_str!("../../migrations/0006_device_verification.sql"),
        include_str!("../../migrations/0007_qr_login.sql"),
        include_str!("../../migrations/0008_device_assist.sql"),
        include_str!("../../migrations/0009_session_routes.sql"),
        include_str!("../../migrations/0010_account_refresh.sql"),
        include_str!("../../migrations/0011_assist_id.sql"),
        include_str!("../../migrations/0012_assist_custom.sql"),
    ] {
        sqlx::raw_sql(sql).execute(&pool).await.unwrap();
    }
    sqlx::query("INSERT INTO instance VALUES(1,?,?,?)")
        .bind(crypto::id().unwrap())
        .bind(crypto::token("").unwrap())
        .bind("unused")
        .execute(&pool)
        .await
        .unwrap();
    pool
}
async fn account(pool: &SqlitePool) {
    sqlx::query("INSERT INTO accounts VALUES('account','tester','unused',1,1)")
        .execute(pool)
        .await
        .unwrap();
}

#[tokio::test]
async fn heartbeat_and_mailbox_make_no_d1_requests_and_revoke_is_atomic() {
    let (remote, url, task) = mock().await;
    let pool = local_pool().await;
    account(&pool).await;
    let device = "a".repeat(64);
    let token = crypto::token("d1_").unwrap();
    let account_token = crypto::token("a1_").unwrap();
    sqlx::query("INSERT INTO devices(device_id,verification_code,account_id,public_key,display_name,platform,created_at) VALUES(?,'0123456789','account',?,'host','windows',1)")
        .bind(&device).bind(crypto::b64(&[1;32])).execute(&pool).await.unwrap();
    for (token, device) in [(&token, Some(device.as_str())), (&account_token, None)] {
        sqlx::query("INSERT INTO tokens VALUES(?,'account',?,?)")
            .bind(crypto::digest(token.as_bytes()))
            .bind(device)
            .bind(crypto::now() + 3600)
            .execute(&pool)
            .await
            .unwrap();
    }
    let persistence = Persistence::connect(&pool, client::Client::testing(url))
        .await
        .unwrap();
    let config = serde_json::from_value(json!({"https_origin":"https://example.com","https_bind":"127.0.0.1:8443","tls_cert":"unused","tls_key":"unused","database":"unused","registration_mode":"closed","invite_hashes":[]})).unwrap();
    let app = crate::api::router_with_persistence(pool.clone(), config, None, Some(persistence));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let api = tokio::spawn(async move {
        axum::serve(
            listener,
            app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
        )
        .await
        .unwrap();
    });
    let http = reqwest::Client::new();
    let calls = remote.calls.load(Ordering::SeqCst);
    for _ in 0..20 {
        // 推进测试中的限频窗口，无需实际等待十分钟。
        sqlx::query("DELETE FROM rate_limits")
            .execute(&pool)
            .await
            .unwrap();
        let r = http
            .put(format!("{base}/v0/devices/{device}/lease"))
            .bearer_auth(&token)
            .json(&json!({"accepting_sessions":true,"listen_window_seconds":120}))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 200, "{}", r.text().await.unwrap());
        let r = http
            .get(format!("{base}/v0/mailbox"))
            .bearer_auth(&token)
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 200, "{}", r.text().await.unwrap());
    }
    assert_eq!(remote.calls.load(Ordering::SeqCst), calls);
    let r = http
        .delete(format!("{base}/v0/devices/{device}"))
        .bearer_auth(&account_token)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 204);
    assert_eq!(remote.calls.load(Ordering::SeqCst), calls + 1);
    let revoked: i64 = sqlx::query_scalar(
        "SELECT json_extract(body,'$.revoked') FROM onexus_records WHERE kind='devices'",
    )
    .fetch_one(&remote.pool)
    .await
    .unwrap();
    assert_eq!(revoked, 1);
    let device_tokens: i64 = sqlx::query_scalar("SELECT count(*) FROM onexus_records WHERE kind='tokens' AND json_extract(body,'$.device_id') IS NOT NULL").fetch_one(&remote.pool).await.unwrap();
    assert_eq!(device_tokens, 0);
    let r = http
        .post(format!("{base}/v0/auth/logout"))
        .bearer_auth(&account_token)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 204);
    assert_eq!(remote.calls.load(Ordering::SeqCst), calls + 2);
    let tokens: i64 = sqlx::query_scalar("SELECT count(*) FROM onexus_records WHERE kind='tokens'")
        .fetch_one(&remote.pool)
        .await
        .unwrap();
    assert_eq!(tokens, 0);
    api.abort();
    task.abort();
}

#[tokio::test]
async fn uncertain_remote_commit_recovers_on_restart() {
    let (remote, url, task) = mock().await;
    let pool = local_pool().await;
    account(&pool).await;
    let persistence = Persistence::connect(&pool, client::Client::testing(url.clone()))
        .await
        .unwrap();
    let mut tx = pool.begin().await.unwrap();
    sqlx::query("UPDATE accounts SET active=0")
        .execute(&mut *tx)
        .await
        .unwrap();
    remote.lose_response.store(true, Ordering::SeqCst);
    remote.fail_revisions.store(true, Ordering::SeqCst);
    assert!(persistence.commit(tx).await.is_err());
    assert!(!persistence.healthy());
    remote.fail_revisions.store(false, Ordering::SeqCst);
    let active: i64 = sqlx::query_scalar("SELECT active FROM accounts")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(active, 1);
    let persistence = Persistence::connect(&pool, client::Client::testing(url))
        .await
        .unwrap();
    assert!(persistence.healthy());
    let active: i64 = sqlx::query_scalar("SELECT active FROM accounts")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(active, 0);
    task.abort();
}

#[tokio::test]
async fn transient_write_response_loss_succeeds_without_uncertain() {
    let (remote, url, task) = mock().await;
    let pool = local_pool().await;
    account(&pool).await;
    let persistence = Persistence::connect(&pool, client::Client::testing(url))
        .await
        .unwrap();
    let mut tx = pool.begin().await.unwrap();
    sqlx::query("UPDATE accounts SET active=0")
        .execute(&mut *tx)
        .await
        .unwrap();
    remote.lose_response.store(true, Ordering::SeqCst);
    persistence.commit(tx).await.unwrap();
    assert!(persistence.healthy());
    let active: i64 = sqlx::query_scalar("SELECT active FROM accounts")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(active, 0);
    task.abort();
}

#[tokio::test]
async fn recover_clears_uncertain_when_revision_matches() {
    let (remote, url, task) = mock().await;
    let pool = local_pool().await;
    account(&pool).await;
    let persistence = Persistence::connect(&pool, client::Client::testing(url))
        .await
        .unwrap();
    let mut tx = pool.begin().await.unwrap();
    sqlx::query("UPDATE accounts SET active=0")
        .execute(&mut *tx)
        .await
        .unwrap();
    remote.reject_updates.store(true, Ordering::SeqCst);
    assert!(persistence.commit(tx).await.is_err());
    assert!(!persistence.healthy());
    remote.reject_updates.store(false, Ordering::SeqCst);
    let mut conn = pool.acquire().await.unwrap();
    assert!(persistence.recover(&mut conn).await.unwrap());
    assert!(persistence.healthy());
    task.abort();
}

#[tokio::test]
async fn empty_local_cache_restores_durable_data_and_stale_writer_is_rejected() {
    let (remote, url, task) = mock().await;
    let pool = local_pool().await;
    account(&pool).await;
    let first = Persistence::connect(&pool, client::Client::testing(url.clone()))
        .await
        .unwrap();
    let fresh = local_pool().await;
    let second = Persistence::connect(&fresh, client::Client::testing(url.clone()))
        .await
        .unwrap();
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM accounts")
        .fetch_one(&fresh)
        .await
        .unwrap();
    assert_eq!(count, 1);
    let mut tx = pool.begin().await.unwrap();
    sqlx::query("UPDATE accounts SET username='newname'")
        .execute(&mut *tx)
        .await
        .unwrap();
    first.commit(tx).await.unwrap();
    let mut tx = fresh.begin().await.unwrap();
    sqlx::query("UPDATE accounts SET username='stale'")
        .execute(&mut *tx)
        .await
        .unwrap();
    assert!(second.commit(tx).await.is_err());
    let name: String = sqlx::query_scalar(
        "SELECT json_extract(body,'$.username') FROM onexus_records WHERE kind='accounts'",
    )
    .fetch_one(&remote.pool)
    .await
    .unwrap();
    assert_eq!(name, "newname");
    task.abort();
}

#[tokio::test]
async fn rolled_back_business_changes_never_reach_d1() {
    let (remote, url, task) = mock().await;
    let pool = local_pool().await;
    let persistence = Persistence::connect(&pool, client::Client::testing(url))
        .await
        .unwrap();
    let calls = remote.calls.load(Ordering::SeqCst);
    let mut tx = pool.begin().await.unwrap();
    sqlx::query("SAVEPOINT business")
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::query("INSERT INTO accounts VALUES('account','test','unused',1,1)")
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::query("ROLLBACK TO business")
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::query("RELEASE business")
        .execute(&mut *tx)
        .await
        .unwrap();
    persistence.commit(tx).await.unwrap();
    assert_eq!(remote.calls.load(Ordering::SeqCst), calls);
    task.abort();
}

#[tokio::test]
async fn initial_import_response_loss_can_recover_original_local_accounts() {
    let (remote, url, task) = mock().await;
    let pool = local_pool().await;
    account(&pool).await;
    remote.lose_response.store(true, Ordering::SeqCst);
    let recovered = Persistence::connect(&pool, client::Client::testing(url.clone()))
        .await
        .unwrap();
    assert!(recovered.healthy());
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM accounts")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(count, 1);
    let unrelated = local_pool().await;
    account(&unrelated).await;
    assert!(
        Persistence::connect(&unrelated, client::Client::testing(url))
            .await
            .is_err()
    );
    task.abort();
}

#[tokio::test]
async fn verification_code_survives_remote_restore_after_rotation() {
    let (_remote, url, task) = mock().await;
    let pool = local_pool().await;
    account(&pool).await;
    sqlx::query("INSERT INTO devices(device_id,verification_code,account_id,public_key,display_name,platform,created_at) VALUES('device','0123456789','account','key','host','windows',1)")
        .execute(&pool).await.unwrap();
    let first = Persistence::connect(&pool, client::Client::testing(url.clone()))
        .await
        .unwrap();
    let mut tx = pool.begin().await.unwrap();
    sqlx::query("UPDATE devices SET verification_code='ZYXWV98765' WHERE device_id='device'")
        .execute(&mut *tx)
        .await
        .unwrap();
    first.commit(tx).await.unwrap();
    let fresh = local_pool().await;
    Persistence::connect(&fresh, client::Client::testing(url))
        .await
        .unwrap();
    let row = sqlx::query("SELECT verification_code FROM devices WHERE device_id='device'")
        .fetch_one(&fresh)
        .await
        .unwrap();
    assert_eq!(row.get::<String, _>("verification_code"), "ZYXWV98765");
    task.abort();
}

#[tokio::test]
async fn restore_clears_transient_tables_with_foreign_keys_before_devices() {
    let (_remote, url, task) = mock().await;
    let pool = local_pool().await;
    account(&pool).await;
    sqlx::query("INSERT INTO devices(device_id,verification_code,account_id,public_key,display_name,platform,created_at) VALUES('device','0123456789','account','key','host','windows',1)")
        .execute(&pool).await.unwrap();
    let first = Persistence::connect(&pool, client::Client::testing(url.clone()))
        .await
        .unwrap();
    // 写入依赖 devices/accounts 外键的短时表记录，再模拟 D1 版本变化触发本地 restore。
    sqlx::query("INSERT INTO sponsored_routes(route_id,session_id,sponsor,sponsor_token,guest_id,guest_key,issuer,sponsor_nonce,guest_nonce,expires_at) VALUES('r1','s1','device','tok','g1','gk','iss','sn','gn',9999999999)")
        .execute(&pool).await.unwrap();
    sqlx::query("INSERT INTO assist_codes(device_id,challenge_id,code_digest,expires_at) VALUES('device','c1','d1',9999999999)")
        .execute(&pool).await.unwrap();
    sqlx::query("INSERT INTO qr_login_requests(request_id,claim_hash,device_name,verification_code,expires_at,state,approved_account_id,approver_token_hash) VALUES('q1','ch','pc','123456',9999999999,'approved','account','th')")
        .execute(&pool).await.unwrap();
    let other = local_pool().await;
    let second = Persistence::connect(&other, client::Client::testing(url.clone()))
        .await
        .unwrap();
    let mut tx = other.begin().await.unwrap();
    sqlx::query("UPDATE accounts SET username='updated'")
        .execute(&mut *tx)
        .await
        .unwrap();
    second.commit(tx).await.unwrap();
    drop(first);
    // 重新连接带外键的本地库，验证 restore 不会触发 FOREIGN KEY constraint failed。
    let recovered = Persistence::connect(&pool, client::Client::testing(url))
        .await
        .unwrap();
    assert!(recovered.healthy());
    let username: String = sqlx::query_scalar("SELECT username FROM accounts WHERE account_id='account'")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(username, "updated");
    task.abort();
}

#[path = "session_recovery_tests.rs"]
mod session_recovery_tests;
