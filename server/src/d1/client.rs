// SPDX-License-Identifier: AGPL-3.0-only
use crate::DeployResult;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{path::PathBuf, time::Duration};

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub account_id: String,
    pub database_id: String,
    pub api_token_file: PathBuf,
}
impl Config {
    pub fn validate(&self) -> DeployResult<()> {
        if self.account_id.len() != 32
            || !self.account_id.bytes().all(|b| b.is_ascii_hexdigit())
            || self.database_id.len() != 36
            || !self
                .database_id
                .bytes()
                .all(|b| b.is_ascii_hexdigit() || b == b'-')
            || self.api_token_file.as_os_str().is_empty()
        {
            return Err("D1 account_id、database_id 或 api_token_file 无效".into());
        }
        Ok(())
    }
}

struct QueryError {
    message: String,
    transient: bool,
}
impl QueryError {
    fn transient(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            transient: true,
        }
    }
    fn permanent(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            transient: false,
        }
    }
}
impl From<QueryError> for Box<dyn std::error::Error + Send + Sync> {
    fn from(error: QueryError) -> Self {
        error.message.into()
    }
}

const RETRY_DELAYS: [Duration; 2] = [Duration::from_millis(250), Duration::from_millis(1000)];

pub struct Client {
    http: reqwest::Client,
    url: String,
    token: String,
}
impl Client {
    pub fn new(config: &Config) -> DeployResult<Self> {
        config.validate()?;
        let token = std::fs::read_to_string(&config.api_token_file)?
            .trim()
            .to_owned();
        if token.is_empty() {
            return Err("D1 API token 文件为空".into());
        }
        Ok(Self {
            http: reqwest::Client::builder()
                .connect_timeout(Duration::from_secs(3))
                .timeout(Duration::from_secs(8))
                .redirect(reqwest::redirect::Policy::none())
                .build()?,
            url: format!(
                "https://api.cloudflare.com/client/v4/accounts/{}/d1/database/{}/query",
                config.account_id, config.database_id
            ),
            token,
        })
    }
    async fn query_once(&self, sql: &str, params: &[Value]) -> Result<Vec<Value>, QueryError> {
        let response = self
            .http
            .post(&self.url)
            .bearer_auth(&self.token)
            .json(&json!({"sql": sql, "params": params}))
            .send()
            .await
            .map_err(|error| {
                let status = if error.is_timeout() {
                    "D1 请求超时"
                } else if error.is_connect() {
                    "D1 连接失败"
                } else {
                    "D1 网络请求失败"
                };
                QueryError::transient(status)
            })?;
        // 错误正文可能包含 SQL 和业务数据，日志只记录状态与固定错误。
        let status = response.status();
        if !status.is_success() {
            let message = format!("D1 HTTP {}", status.as_u16());
            return if status.as_u16() == 429 || status.is_server_error() {
                Err(QueryError::transient(message))
            } else {
                Err(QueryError::permanent(message))
            };
        }
        let body: Value = response
            .json()
            .await
            .map_err(|_| QueryError::permanent("D1 响应 JSON 无效"))?;
        if body["success"] != true {
            return Err(QueryError::permanent("D1 请求失败"));
        }
        let results = body["result"]
            .as_array()
            .ok_or_else(|| QueryError::permanent("D1 响应缺少 result"))?;
        if results.len() != 1 || results[0]["success"] != true {
            return Err(QueryError::permanent("D1 SQL 执行失败"));
        }
        Ok(results[0]["results"]
            .as_array()
            .ok_or_else(|| QueryError::permanent("D1 响应缺少 results"))?
            .clone())
    }
    pub async fn query(&self, sql: &str, params: Vec<Value>) -> DeployResult<Vec<Value>> {
        let mut last_error = None;
        for delay in RETRY_DELAYS
            .into_iter()
            .map(Some)
            .chain(std::iter::once(None))
        {
            match self.query_once(sql, &params).await {
                Ok(rows) => return Ok(rows),
                Err(error) if error.transient => {
                    if let Some(delay) = delay {
                        last_error = Some(error.message);
                        tokio::time::sleep(delay).await;
                    } else {
                        return Err(error.into());
                    }
                }
                Err(error) => return Err(error.into()),
            }
        }
        Err(last_error.unwrap_or_else(|| "D1 请求失败".into()).into())
    }
    pub async fn revision(&self) -> DeployResult<String> {
        let rows = self
            .query(
                "SELECT revision FROM onexus_head WHERE singleton=1 AND version=1",
                vec![],
            )
            .await?;
        rows.first()
            .and_then(|r| r["revision"].as_str())
            .map(str::to_owned)
            .ok_or_else(|| "D1 schema 缺失或版本不支持；请先执行 deploy/d1/schema.sql".into())
    }
    pub async fn write(&self, previous: &str, revision: &str, changes: &str) -> DeployResult<()> {
        if changes.len() > 1_000_000 {
            return Err("D1 单次持久化超过 1 MB；请拆分导入".into());
        }
        let sql = "UPDATE onexus_head SET revision=?,changes=? WHERE singleton=1 AND version=1 AND revision=? RETURNING revision";
        let params = [json!(revision), json!(changes), json!(previous)];
        for delay in RETRY_DELAYS
            .into_iter()
            .map(Some)
            .chain(std::iter::once(None))
        {
            match self.query_once(sql, &params).await {
                Ok(rows) => {
                    if rows.len() == 1 && rows[0]["revision"] == revision {
                        return Ok(());
                    }
                    if self.revision().await.ok().as_deref() == Some(revision) {
                        return Ok(());
                    }
                    return Err("D1 版本冲突：同一数据库只能由一个 Rust 实例运行".into());
                }
                Err(error) if error.transient => {
                    if let Some(delay) = delay {
                        tokio::time::sleep(delay).await;
                    }
                    if let Ok(remote) = self.revision().await {
                        if remote == revision {
                            return Ok(());
                        }
                        if remote != previous {
                            return Err("D1 版本冲突：同一数据库只能由一个 Rust 实例运行".into());
                        }
                    }
                }
                Err(error) => return Err(error.into()),
            }
        }
        Err("D1 写入多次失败".into())
    }
}

#[cfg(test)]
impl Client {
    pub fn testing(url: String) -> Self {
        Self {
            http: reqwest::Client::new(),
            url,
            token: "test-token".into(),
        }
    }
}
