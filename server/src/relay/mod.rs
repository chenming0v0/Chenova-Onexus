// SPDX-License-Identifier: AGPL-3.0-only
pub mod config;
pub mod policy;
mod socket;
mod udp;

use crate::{
    DeployResult, crypto,
    error::{ApiError, ApiResult},
};
use config::RelayConfig;
use policy::{Bucket, Quotas};
use serde_json::{Value, json};
use sqlx::{Row, SqlitePool};
use std::{
    collections::HashMap,
    net::SocketAddr,
    sync::{
        Arc, Mutex, OnceLock, Weak,
        atomic::{AtomicBool, AtomicI64, Ordering},
    },
    time::{Duration, Instant},
};
use turn::{
    auth::AuthHandler,
    server::{
        Server,
        config::{ConnConfig, ServerConfig},
    },
};

pub struct Grant {
    pub username: String,
    password: String,
    pub session: String,
    pub account: String,
    pub device: String,
    token_hash: String,
    sponsored: Option<String>,
    pub revoked: AtomicBool,
    pub sockets: Mutex<Vec<Weak<dyn webrtc_util::Conn + Send + Sync>>>,
    admission_until: AtomicI64,
    deadline: Mutex<(i64, Instant)>,
    pub device_rate: Arc<Mutex<Bucket>>,
    pub account_rate: Arc<Mutex<Bucket>>,
}
impl Grant {
    pub fn live(&self) -> bool {
        let (expiry, checked) = *self.deadline.lock().unwrap();
        !self.revoked.load(Ordering::Acquire)
            && expiry > crypto::now()
            && checked.elapsed() < Duration::from_secs(2)
    }
    pub fn traffic(&self, size: usize) -> bool {
        self.live()
            && self.device_rate.lock().unwrap().take(size)
            && self.account_rate.lock().unwrap().take(size)
    }
}

pub struct Runtime {
    pub config: RelayConfig,
    pub entries: Mutex<HashMap<String, Arc<Grant>>>,
    // 固定0.17.3的单UDP listener顺序处理请求；generator仅在库验证完整性后读取此上下文。
    pub current: Mutex<Option<String>>,
    pub quotas: Arc<Mutex<Quotas>>,
    server: OnceLock<Arc<Server>>,
    reconcile_lock: tokio::sync::Mutex<()>,
    pool: SqlitePool,
}
impl Runtime {
    pub async fn start(config: RelayConfig, database: &str) -> DeployResult<Arc<Self>> {
        config.validate()?;
        // WAL只读连接读取已提交授权，避免密码哈希所在的控制面事务阻塞媒体检查。
        let pool = sqlx::sqlite::SqlitePoolOptions::new()
            .max_connections(1)
            .acquire_timeout(Duration::from_millis(750))
            .connect_with(
                sqlx::sqlite::SqliteConnectOptions::new()
                    .filename(database)
                    .read_only(true)
                    .busy_timeout(Duration::from_millis(750)),
            )
            .await?;
        let runtime = Arc::new(Self {
            config,
            entries: Mutex::new(HashMap::new()),
            current: Mutex::new(None),
            quotas: Arc::new(Mutex::new(Quotas::default())),
            server: OnceLock::new(),
            reconcile_lock: tokio::sync::Mutex::new(()),
            pool,
        });
        let listener = socket::Listener::bind(&runtime).await?;
        let server = Server::new(ServerConfig {
            conn_configs: vec![ConnConfig {
                conn: Arc::new(listener),
                relay_addr_generator: Box::new(socket::Generator(Arc::downgrade(&runtime))),
            }],
            realm: "onexus".into(),
            auth_handler: Arc::new(Auth(Arc::downgrade(&runtime))),
            channel_bind_timeout: Duration::from_secs(600),
            alloc_close_notify: None,
        })
        .await?;
        let _ = runtime.server.set(Arc::new(server));
        Ok(runtime)
    }
    pub fn issue(
        &self,
        session: &str,
        account: &str,
        device: &str,
        token_hash: &str,
        expiry: i64,
        now: i64,
    ) -> ApiResult<Value> {
        self.issue_inner(None, session, account, device, token_hash, expiry, now)
    }
    pub fn issue_route(
        &self,
        route: &str,
        session: &str,
        account: &str,
        device: &str,
        token: &str,
        expiry: i64,
        now: i64,
    ) -> ApiResult<Value> {
        self.issue_inner(Some(route), session, account, device, token, expiry, now)
    }
    fn issue_inner(
        &self,
        route: Option<&str>,
        session: &str,
        account: &str,
        device: &str,
        token_hash: &str,
        expiry: i64,
        now: i64,
    ) -> ApiResult<Value> {
        let mut entries = self.entries.lock().unwrap();
        if let Some(grant) = entries.values().find(|g| {
            g.sponsored.as_deref() == route
                && g.token_hash == token_hash
                && g.session == session
                && g.device == device
                && !g.revoked.load(Ordering::Acquire)
        }) {
            grant
                .admission_until
                .store((now + 60).min(expiry), Ordering::Release);
            *grant.deadline.lock().unwrap() = (expiry, Instant::now());
            return Ok(self.credentials(grant));
        }
        if entries.len() >= 128
            || entries.values().filter(|g| g.device == device).count() >= 2
            || entries.values().filter(|g| g.account == account).count() >= 20
        {
            return Err(ApiError::quota());
        }
        let device_rate = entries
            .values()
            .find(|g| g.device == device)
            .map(|g| g.device_rate.clone())
            .unwrap_or_else(|| {
                Arc::new(Mutex::new(Bucket::new(
                    self.config.bytes_per_second,
                    self.config.packets_per_second,
                )))
            });
        let account_rate = entries
            .values()
            .find(|g| g.account == account)
            .map(|g| g.account_rate.clone())
            .unwrap_or_else(|| {
                Arc::new(Mutex::new(Bucket::new(
                    self.config.bytes_per_second * 4,
                    self.config.packets_per_second * 4,
                )))
            });
        let grant = Arc::new(Grant {
            username: crypto::id()?,
            password: crypto::token("")?,
            session: session.into(),
            account: account.into(),
            device: device.into(),
            token_hash: token_hash.into(),
            sponsored: route.map(str::to_owned),
            revoked: AtomicBool::new(false),
            sockets: Mutex::new(Vec::new()),
            admission_until: AtomicI64::new((now + 60).min(expiry)),
            deadline: Mutex::new((expiry, Instant::now())),
            device_rate,
            account_rate,
        });
        let result = self.credentials(&grant);
        entries.insert(grant.username.clone(), grant);
        Ok(result)
    }
    fn credentials(&self, grant: &Grant) -> Value {
        json!({"session_id":grant.session,"device_id":grant.device,"requested_grant":"media_session",
            "urls":[self.config.url()],"username":grant.username,"password":grant.password,"realm":"onexus",
            "credential_expires_at":grant.admission_until.load(Ordering::Acquire),
            "session_expires_at":grant.deadline.lock().unwrap().0,"refresh_after_seconds":30,
            "allocation_lifetime_seconds":600})
    }
    pub async fn revoke(&self, session: &str, device: &str) {
        let usernames = {
            let entries = self.entries.lock().unwrap();
            entries
                .values()
                .filter(|g| g.session == session && g.device == device)
                .map(|g| {
                    g.revoked.store(true, Ordering::Release);
                    g.username.clone()
                })
                .collect::<Vec<_>>()
        };
        self.remove(usernames).await;
    }
    async fn remove(&self, usernames: Vec<String>) {
        for username in usernames {
            let grant = self.entries.lock().unwrap().remove(&username);
            if let Some(g) = grant {
                g.revoked.store(true, Ordering::Release);
                let sockets = std::mem::take(&mut *g.sockets.lock().unwrap());
                for socket in sockets.into_iter().filter_map(|s| s.upgrade()) {
                    let _ = socket.close().await;
                }
            }
            if let Some(server) = self.server.get() {
                let _ = server.delete_allocations_by_username(username).await;
            }
        }
    }
    pub async fn reconcile(&self) {
        let _lock = self.reconcile_lock.lock().await;
        // 查询前固定本轮凭据，不能把并发新建凭据与较早的数据库快照混用。
        let grants = self
            .entries
            .lock()
            .unwrap()
            .values()
            .cloned()
            .collect::<Vec<_>>();
        if grants.is_empty() {
            return;
        }
        let ids: Vec<&str> = grants.iter().map(|g| g.session.as_str()).collect();
        let query = sqlx::query("SELECT s.session_id,da.account_id AS initiator_account,db.account_id AS target_account,s.initiator,s.target,ta.hash AS initiator_token,tb.hash AS target_token,min(s.expires_at,ta.expires_at,tb.expires_at) AS expiry FROM sessions s JOIN accounts a ON a.account_id=s.account_id AND a.active=1 JOIN devices da ON da.device_id=s.initiator AND da.account_id=s.account_id AND da.revoked=0 JOIN devices db ON db.device_id=s.target AND db.revoked=0 JOIN accounts ab ON ab.account_id=db.account_id AND ab.active=1 JOIN tokens ta ON ta.device_id=da.device_id AND ta.account_id=s.account_id JOIN tokens tb ON tb.device_id=db.device_id AND tb.account_id=db.account_id WHERE s.session_id IN (SELECT value FROM json_each(?)) AND s.state='accepted' AND s.requested_grant='media_session' AND s.media_lease_max_expires_at IS NOT NULL")
            .bind(serde_json::to_string(&ids).unwrap()).fetch_all(&self.pool);
        let rows = match tokio::time::timeout(Duration::from_millis(750), query).await {
            Ok(Ok(rows)) => rows,
            _ => Vec::new(),
        };
        let route_ids: Vec<&str> = grants
            .iter()
            .filter_map(|g| g.sponsored.as_deref())
            .collect();
        let sponsored = if route_ids.is_empty() {
            Vec::new()
        } else {
            let read=sqlx::query("SELECT r.route_id,r.session_id,r.sponsor,r.guest_id,r.sponsor_token,d.account_id,min(r.expires_at,t.expires_at) AS expiry FROM sponsored_routes r JOIN devices d ON d.device_id=r.sponsor AND d.revoked=0 JOIN accounts a ON a.account_id=d.account_id AND a.active=1 JOIN tokens t ON t.hash=r.sponsor_token AND t.device_id=d.device_id AND t.account_id=d.account_id WHERE r.closed=0 AND r.route_id IN (SELECT value FROM json_each(?))").bind(serde_json::to_string(&route_ids).unwrap()).fetch_all(&self.pool);
            tokio::time::timeout(Duration::from_millis(750), read)
                .await
                .ok()
                .and_then(Result::ok)
                .unwrap_or_default()
        };
        let checked = Instant::now();
        let mut removed = Vec::new();
        for grant in grants {
            let expiry = if let Some(route) = grant.sponsored.as_deref() {
                sponsored
                    .iter()
                    .find(|r| {
                        r.get::<String, _>("route_id") == route
                            && r.get::<String, _>("session_id") == grant.session
                            && r.get::<String, _>("account_id") == grant.account
                            && r.get::<String, _>("sponsor_token") == grant.token_hash
                            && (r.get::<String, _>("sponsor") == grant.device
                                || r.get::<String, _>("guest_id") == grant.device)
                    })
                    .map_or(0, |r| r.get::<i64, _>("expiry"))
            } else {
                rows.iter()
                    .find(|row| {
                        row.get::<String, _>("session_id") == grant.session
                            && ((row.get::<String, _>("initiator") == grant.device
                                && row.get::<String, _>("initiator_account") == grant.account
                                && row.get::<String, _>("initiator_token") == grant.token_hash)
                                || (row.get::<String, _>("target") == grant.device
                                    && row.get::<String, _>("target_account") == grant.account
                                    && row.get::<String, _>("target_token") == grant.token_hash))
                    })
                    .map_or(0, |row| row.get::<i64, _>("expiry"))
            };
            if expiry <= crypto::now() || grant.revoked.load(Ordering::Acquire) {
                grant.revoked.store(true, Ordering::Release);
                removed.push(grant.username.clone());
            } else {
                *grant.deadline.lock().unwrap() = (expiry, checked);
            }
        }
        if !removed.is_empty() {
            eprintln!(
                "relay reconcile 移除 {} 个分配（{}）",
                removed.len(),
                crypto::now()
            );
        }
        self.remove(removed).await;
    }
    pub async fn close(&self) {
        for g in self.entries.lock().unwrap().values() {
            g.revoked.store(true, Ordering::Release);
        }
        if let Some(server) = self.server.get() {
            let _ = server.close().await;
        }
        self.entries.lock().unwrap().clear();
        self.pool.close().await;
    }
}
struct Auth(Weak<Runtime>);
impl AuthHandler for Auth {
    fn password_algorithms(&self) -> Vec<u16> {
        vec![2, 1]
    }
    fn auth_handle(
        &self,
        username: &str,
        realm: &str,
        source: SocketAddr,
    ) -> std::result::Result<Vec<u8>, turn::Error> {
        self.auth_handle_algorithm(username, realm, source, 1)
    }
    fn auth_handle_algorithm(
        &self,
        username: &str,
        realm: &str,
        _source: SocketAddr,
        algorithm: u16,
    ) -> std::result::Result<Vec<u8>, turn::Error> {
        let runtime = self.0.upgrade().ok_or(turn::Error::ErrClosed)?;
        let entries = runtime.entries.lock().unwrap();
        let grant = entries
            .get(username)
            .filter(|g| g.live() && g.admission_until.load(Ordering::Acquire) > crypto::now())
            .ok_or_else(|| {
                if let Some(g) = entries.get(username) {
                    eprintln!(
                        "relay 拒绝认证: live={} admission={} now={} revoked={}",
                        g.live(),
                        g.admission_until.load(Ordering::Acquire),
                        crypto::now(),
                        g.revoked.load(Ordering::Acquire)
                    );
                }
                turn::Error::ErrClosed
            })?;
        if realm != "onexus" {
            return Err(turn::Error::ErrClosed);
        }
        turn::auth::generate_auth_key_algorithm(username, realm, &grant.password, algorithm)
    }
}

pub fn configuration(config: &crate::config::Config) -> Value {
    let enabled = config.relay.as_ref().is_some_and(|r| r.enabled);
    let relay = config.relay.as_ref();
    json!({"enabled":enabled,"protocol":"turn","transport":"udp","realm":"onexus",
        "urls":if enabled { vec![relay.unwrap().url()] } else { vec![] },
        "credential_ttl_seconds":60,"allocation_lifetime_seconds":600,"authorization_check_seconds":2,
        "max_peer_udp_payload":1452,"dont_fragment":enabled,
        "max_allocations_per_device":2,"max_allocations_per_account":20,"max_allocations":128,
        "bytes_per_second_per_device":relay.map_or(4_000_000,|r|r.bytes_per_second),
        "packets_per_second_per_device":relay.map_or(8000,|r|r.packets_per_second),
        "account_rate_multiplier":4,"peer_policy":"public_ipv4_only"})
}
pub fn registry(config: &crate::config::Config) -> Value {
    json!({"verification":"unverified","notice":"未校验：条目不构成可信身份或可用性背书，请独立核对HTTPS证书与运营者。","items":config.relay_registry})
}
