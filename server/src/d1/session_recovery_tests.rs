// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use reqwest::{Client, RequestBuilder};

struct Api {
    base: String,
    http: Client,
    task: tokio::task::JoinHandle<()>,
}
impl Drop for Api {
    fn drop(&mut self) {
        self.task.abort();
    }
}
impl Api {
    async fn start(pool: &SqlitePool, url: &str) -> Self {
        let persistence = Persistence::connect(pool, client::Client::testing(url.into()))
            .await
            .unwrap();
        let config = serde_json::from_value(json!({"https_origin":"https://example.com","https_bind":"127.0.0.1:8443","tls_cert":"unused","tls_key":"unused","database":"unused","registration_mode":"open","invite_hashes":[]})).unwrap();
        let app =
            crate::api::router_with_persistence(pool.clone(), config, None, Some(persistence));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}/v0", listener.local_addr().unwrap());
        let task = tokio::spawn(async move {
            axum::serve(
                listener,
                app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
            )
            .await
            .unwrap();
        });
        Self {
            base,
            http: Client::new(),
            task,
        }
    }
    fn post(&self, route: &str) -> RequestBuilder {
        self.http.post(format!("{}/auth/{route}", self.base))
    }
    fn account(&self, access: &Value) -> RequestBuilder {
        self.http
            .get(format!("{}/account", self.base))
            .bearer_auth(access.as_str().unwrap())
    }
}

async fn send(request: RequestBuilder, status: u16) -> Value {
    let response = request.send().await.unwrap();
    let actual = response.status().as_u16();
    let body = response.text().await.unwrap();
    assert_eq!(actual, status, "HTTP 响应状态不符");
    if body.is_empty() {
        Value::Null
    } else {
        serde_json::from_str(&body).unwrap()
    }
}

#[tokio::test]
async fn refresh_retries_survive_d1_restore_and_logout_is_per_login() {
    let (_remote, url, task) = mock().await;
    let pool = local_pool().await;
    let api = Api::start(&pool, &url).await;
    let credentials = json!({"username":"recovery_user","password":"Restore-test-password-42"});
    send(api.post("register").json(&credentials), 201).await;
    let legacy = send(api.post("login").json(&credentials), 200).await;
    assert!(
        legacy["refresh_token"]
            .as_str()
            .unwrap()
            .starts_with("r1_")
    );
    let login = send(
        api.post("login")
            .header("Prefer", "persistent-session")
            .json(&credentials),
        200,
    )
    .await;
    let body = json!({"refresh_token":login["refresh_token"]});
    send(api.account(&login["refresh_token"]), 401).await;
    sqlx::query("UPDATE tokens SET expires_at=0 WHERE hash=?")
        .bind(crypto::digest(
            login["access_token"].as_str().unwrap().as_bytes(),
        ))
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("UPDATE account_refresh_sessions SET expires_at=?")
        .bind(crypto::now() + 60)
        .execute(&pool)
        .await
        .unwrap();
    send(api.account(&login["access_token"]), 401).await;
    let before = crypto::now();
    let (one, two) = tokio::join!(
        send(api.post("refresh").json(&body), 200),
        send(api.post("refresh").json(&body), 200)
    );
    assert_ne!(one["access_token"], two["access_token"]);
    for renewed in [&one, &two] {
        assert_eq!(renewed["account"], login["account"]);
        assert!(renewed["expires_at"].as_i64().unwrap() >= before + 12 * 3600);
        assert!(renewed["expires_at"].as_i64().unwrap() <= before + 12 * 3600 + 60);
        assert!(renewed.get("refresh_token").is_none());
    }
    drop(api);
    let fresh = local_pool().await;
    let api = Api::start(&fresh, &url).await;
    let deadline: i64 = sqlx::query_scalar(
        "SELECT expires_at FROM account_refresh_sessions WHERE refresh_hash=?",
    )
    .bind(crypto::digest(
        login["refresh_token"].as_str().unwrap().as_bytes(),
    ))
    .fetch_one(&fresh)
    .await
    .unwrap();
    assert!(deadline >= before + 30 * 86_400);
    assert!(deadline <= before + 30 * 86_400 + 60);
    for renewed in [&one, &two] {
        send(api.account(&renewed["access_token"]), 200).await;
    }
    send(
        api.post("logout")
            .bearer_auth(one["access_token"].as_str().unwrap()),
        204,
    )
    .await;
    send(api.post("refresh").json(&body), 401).await;
    for renewed in [&one, &two] {
        send(api.account(&renewed["access_token"]), 401).await;
    }
    send(api.account(&legacy["access_token"]), 200).await;
    drop(api);
    let restored = local_pool().await;
    let api = Api::start(&restored, &url).await;
    send(api.post("refresh").json(&body), 401).await;
    send(api.account(&two["access_token"]), 401).await;
    task.abort();
}

#[tokio::test]
async fn qr_claim_opts_in_independently_and_refresh_only_revoke_is_idempotent() {
    let (_remote, url, task) = mock().await;
    let pool = local_pool().await;
    let api = Api::start(&pool, &url).await;
    let credentials = json!({"username":"qr_recovery","password":"Restore-test-password-42"});
    send(api.post("register").json(&credentials), 201).await;
    let phone = send(api.post("login").json(&credentials), 200).await;
    for persistent in [false, true] {
        let qr = send(
            api.post("qr_login").json(&json!({"device_name":"desktop"})),
            201,
        )
        .await;
        let path = format!("qr_login/{}", qr["request_id"].as_str().unwrap());
        let claim = json!({"claim_secret":qr["claim_secret"]});
        send(api.post(&format!("{path}/approve")).bearer_auth(phone["access_token"].as_str().unwrap()).json(&json!({"account_id":phone["account"]["account_id"],"verification_code":qr["verification_code"]})),200).await;
        let mut poll = api.post(&format!("{path}/poll")).json(&claim);
        if persistent {
            poll = poll.header("Prefer", "persistent-session");
        }
        let result = send(poll, 200).await;
        let login = &result["login"];
        assert_eq!(result["state"], "complete");
        assert!(
            login["refresh_token"]
                .as_str()
                .unwrap()
                .starts_with("r1_")
        );
        send(api.post(&format!("{path}/poll")).json(&claim), 410).await;
        let refresh = json!({"refresh_token":login["refresh_token"]});
        let renewed = send(api.post("refresh").json(&refresh), 200).await;
        for _ in 0..2 {
            send(api.post("revoke").json(&refresh), 204).await;
        }
        send(api.post("refresh").json(&refresh), 401).await;
        send(api.account(&login["access_token"]), 401).await;
        send(api.account(&renewed["access_token"]), 401).await;
    }
    let idle = send(
        api.post("login")
            .json(&credentials)
            .header("Prefer", "persistent-session"),
        200,
    )
    .await;
    let refresh = json!({"refresh_token":idle["refresh_token"]});
    sqlx::query("UPDATE accounts SET active=0")
        .execute(&pool)
        .await
        .unwrap();
    send(api.post("refresh").json(&refresh), 401).await;
    sqlx::query("UPDATE accounts SET active=1")
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("UPDATE account_refresh_sessions SET expires_at=0 WHERE refresh_hash=?")
        .bind(crypto::digest(
            idle["refresh_token"].as_str().unwrap().as_bytes(),
        ))
        .execute(&pool)
        .await
        .unwrap();
    send(api.post("refresh").json(&refresh), 401).await;
    send(api.account(&phone["access_token"]), 200).await;
    task.abort();
}

#[tokio::test]
async fn persistent_login_evicts_oldest_session_instead_of_locking_out_at_quota() {
    let (_remote, url, task) = mock().await;
    let pool = local_pool().await;
    let api = Api::start(&pool, &url).await;
    let credentials = json!({"username":"quota_user","password":"Restore-test-password-42"});
    send(api.post("register").json(&credentials), 201).await;
    let mut refreshes = Vec::new();
    for index in 0..33 {
        sqlx::query("DELETE FROM rate_limits")
            .execute(&pool)
            .await
            .unwrap();
        let login = send(
            api.post("login")
                .header("Prefer", "persistent-session")
                .json(&credentials),
            200,
        )
        .await;
        let refresh = login["refresh_token"].as_str().unwrap().to_owned();
        // 让早期登录的到期时间明确更早，验证满额时淘汰最旧会话。
        sqlx::query("UPDATE account_refresh_sessions SET expires_at=? WHERE refresh_hash=?")
            .bind(crypto::now() + 1000 + index)
            .bind(crypto::digest(refresh.as_bytes()))
            .execute(&pool)
            .await
            .unwrap();
        refreshes.push(refresh);
    }
    sqlx::query("DELETE FROM rate_limits")
        .execute(&pool)
        .await
        .unwrap();
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM account_refresh_sessions")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(count, 32);
    send(
        api.post("refresh")
            .json(&json!({"refresh_token": refreshes[0]})),
        401,
    )
    .await;
    send(
        api.post("refresh")
            .json(&json!({"refresh_token": refreshes[32]})),
        200,
    )
    .await;
    task.abort();
}
