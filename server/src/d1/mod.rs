// SPDX-License-Identifier: AGPL-3.0-only
mod client;
mod local;
#[cfg(test)]
mod tests;
use crate::{DeployResult, crypto};
pub use client::Config;
use serde_json::{Value, json};
use sqlx::{Sqlite, SqliteConnection, SqlitePool, Transaction};
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};

pub struct Persistence {
    client: client::Client,
    uncertain: AtomicBool,
    commit_lock: tokio::sync::Mutex<()>,
}
impl Persistence {
    pub async fn start(
        pool: &SqlitePool,
        config: &Config,
        invites: &[String],
    ) -> DeployResult<Arc<Self>> {
        let this = Self::connect(pool, client::Client::new(config)?).await?;
        let mut tx = pool.begin().await?;
        for hash in invites {
            sqlx::query("INSERT OR IGNORE INTO invites(hash) VALUES (?)")
                .bind(hash)
                .execute(&mut *tx)
                .await?;
        }
        this.commit(tx).await?;
        Ok(this)
    }
    async fn connect(pool: &SqlitePool, client: client::Client) -> DeployResult<Arc<Self>> {
        let this = Arc::new(Self {
            client,
            uncertain: AtomicBool::new(false),
            commit_lock: tokio::sync::Mutex::new(()),
        });
        let mut tx = pool.begin().await?;
        local::install(&mut tx).await?;
        let revision = this.client.revision().await?;
        let previous = local::revision(&mut tx).await?;
        if revision.is_empty() {
            if previous.is_some() {
                return Err("D1 已被清空，但本地曾连接 D1；请核对数据库配置".into());
            }
            // 首次启用一次性导入现有身份数据，整个导入原子提交。
            let changes = serde_json::to_string(&local::seed(&mut tx).await?)?;
            let next = crypto::id()?;
            this.client.write("", &next, &changes).await?;
            local::checkpoint(&mut tx, &next).await?;
        } else if previous.as_deref() != Some(&revision) {
            let records = this.download().await?;
            if previous.is_none() {
                let count: i64 = sqlx::query_scalar("SELECT count(*) FROM accounts")
                    .fetch_one(&mut *tx)
                    .await?;
                let identity: String = sqlx::query_scalar("SELECT instance_id FROM instance")
                    .fetch_one(&mut *tx)
                    .await?;
                let remote_identity = records
                    .iter()
                    .find(|r| r["kind"] == "instance")
                    .and_then(|r| r["body"].as_str())
                    .and_then(|b| serde_json::from_str::<Value>(b).ok());
                if count != 0
                    && remote_identity
                        .as_ref()
                        .and_then(|r| r["instance_id"].as_str())
                        != Some(identity.as_str())
                {
                    return Err(
                        "本地账号与已有 D1 数据不能自动合并；请使用新的本地状态目录恢复".into(),
                    );
                }
            }
            if this.client.revision().await? != revision {
                return Err("恢复期间 D1 发生变更；请停止其他实例后重试".into());
            }
            local::restore(&mut tx, &records).await?;
            local::checkpoint(&mut tx, &revision).await?;
        }
        sqlx::query(
            "UPDATE devices SET verification_code=upper(hex(randomblob(5))) WHERE verification_code IS NULL",
        )
        .execute(&mut *tx)
        .await?;
        this.commit(tx).await?;
        Ok(this)
    }
    async fn download(&self) -> DeployResult<Vec<Value>> {
        let mut records = Vec::new();
        let mut kind = String::new();
        let mut id = String::new();
        loop {
            let rows = self.client.query(
                "SELECT kind,id,body FROM onexus_records WHERE (kind,id)>(?,?) ORDER BY kind,id LIMIT 200",
                vec![json!(kind), json!(id)],
            ).await?;
            if rows.is_empty() {
                break;
            }
            let last = rows.last().unwrap();
            kind = last["kind"].as_str().ok_or("D1 kind 无效")?.to_owned();
            id = last["id"].as_str().ok_or("D1 id 无效")?.to_owned();
            records.extend(rows);
        }
        Ok(records)
    }
    pub fn healthy(&self) -> bool {
        !self.uncertain.load(Ordering::Acquire)
    }
    pub async fn recover(&self, db: &mut SqliteConnection) -> DeployResult<bool> {
        let _guard = self.commit_lock.lock().await;
        if self.healthy() {
            return Ok(true);
        }
        let remote = self.client.revision().await?;
        let local = local::revision(db).await?;
        if local.as_deref() == Some(remote.as_str()) {
            self.uncertain.store(false, Ordering::Release);
            return Ok(true);
        }
        Ok(false)
    }
    pub async fn commit(&self, mut tx: Transaction<'_, Sqlite>) -> DeployResult<()> {
        let _guard = self.commit_lock.lock().await;
        if !self.healthy() {
            return Err("D1 提交结果不确定；需重启以恢复持久状态".into());
        }
        let changes = local::pending(&mut tx).await?;
        if changes.is_empty() {
            tx.commit().await?;
            return Ok(());
        }
        let previous = local::revision(&mut tx).await?.ok_or("缺少 D1 本地版本")?;
        let next = crypto::id()?;
        let payload = serde_json::to_string(&changes)?;
        // 网络超时、任务取消、远端成功后本地失败均禁止继续使用旧身份状态。
        // 核对远端版本仍与本地一致时可就地恢复，否则重启以 D1 为准恢复。
        self.uncertain.store(true, Ordering::Release);
        self.client.write(&previous, &next, &payload).await?;
        local::checkpoint(&mut tx, &next).await?;
        tx.commit().await?;
        self.uncertain.store(false, Ordering::Release);
        Ok(())
    }
}

pub async fn commit(
    tx: Transaction<'_, Sqlite>,
    persistence: Option<&Persistence>,
) -> crate::error::ApiResult<()> {
    if let Some(persistence) = persistence {
        persistence.commit(tx).await.map_err(|error| {
            eprintln!("D1 持久化失败: {error}");
            crate::error::ApiError::new(503, "STORE_UNAVAILABLE")
        })
    } else {
        tx.commit().await.map_err(Into::into)
    }
}
