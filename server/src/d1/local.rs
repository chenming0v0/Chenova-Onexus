// SPDX-License-Identifier: AGPL-3.0-only
use crate::DeployResult;
use serde_json::{Value, json};
use sqlx::{Row, SqliteConnection};

// 仅这些列进入 D1；在线租约、邮箱游标、会话和限频留在本机。
const TABLES: &[(&str, &[&str])] = &[
    (
        "instance",
        &["singleton", "instance_id", "cursor_key", "dummy_password"],
    ),
    (
        "accounts",
        &[
            "account_id",
            "username",
            "password_hash",
            "created_at",
            "active",
        ],
    ),
    ("invites", &["hash", "consumed"]),
    (
        "devices",
        &[
            "device_id",
            "verification_code",
            "assist_id",
            "account_id",
            "public_key",
            "display_name",
            "platform",
            "created_at",
            "revoked",
        ],
    ),
    ("tokens", &["hash", "account_id", "device_id", "expires_at"]),
    (
        "account_refresh_sessions",
        &[
            "refresh_hash",
            "account_id",
            "expires_at",
            "current_access_hash",
            "previous_access_hash",
        ],
    ),
];
fn object(columns: &[&str], prefix: &str) -> String {
    format!(
        "json_object({})",
        columns
            .iter()
            .map(|c| format!("'{c}',{prefix}{c}"))
            .collect::<Vec<_>>()
            .join(",")
    )
}
pub async fn install(db: &mut SqliteConnection) -> DeployResult<()> {
    sqlx::query("CREATE TABLE IF NOT EXISTS d1_pending(kind TEXT NOT NULL,id TEXT NOT NULL,body TEXT,PRIMARY KEY(kind,id))").execute(&mut *db).await?;
    sqlx::query("CREATE TABLE IF NOT EXISTS d1_local(singleton INTEGER PRIMARY KEY CHECK(singleton=1),revision TEXT NOT NULL)").execute(&mut *db).await?;
    let old: Option<String> = sqlx::query_scalar(
        "SELECT sql FROM sqlite_master WHERE type='trigger' AND name='d1_devices_UPDATE'",
    )
    .fetch_optional(&mut *db)
    .await?;
    let upgrade =
        old.as_ref().is_none_or(|sql| !sql.contains("assist_id")) && revision(db).await?.is_some();
    if upgrade {
        for event in ["INSERT", "UPDATE", "DELETE"] {
            sqlx::query(&format!("DROP TRIGGER IF EXISTS d1_devices_{event}"))
                .execute(&mut *db)
                .await?;
        }
    }
    for &(table, columns) in TABLES {
        let key = columns[0];
        let body = object(columns, "NEW.");
        for event in ["INSERT", "UPDATE", "DELETE"] {
            let name = format!("d1_{table}_{event}");
            let (id, value) = if event == "DELETE" {
                (format!("OLD.{key}"), "NULL".to_owned())
            } else {
                (format!("NEW.{key}"), body.clone())
            };
            let when = if event == "UPDATE" {
                format!(
                    " WHEN {}",
                    columns
                        .iter()
                        .map(|c| format!("OLD.{c} IS NOT NEW.{c}"))
                        .collect::<Vec<_>>()
                        .join(" OR ")
                )
            } else {
                String::new()
            };
            sqlx::query(&format!("CREATE TRIGGER IF NOT EXISTS {name} AFTER {event} ON {table}{when} BEGIN INSERT INTO d1_pending VALUES ('{table}',CAST({id} AS TEXT),{value}) ON CONFLICT(kind,id) DO UPDATE SET body=excluded.body; END"))
                .execute(&mut *db).await?;
        }
    }
    if upgrade {
        for record in seed(db)
            .await?
            .into_iter()
            .filter(|r| r["kind"] == "devices")
        {
            sqlx::query("INSERT INTO d1_pending VALUES('devices',?,?) ON CONFLICT(kind,id) DO UPDATE SET body=excluded.body")
                .bind(record["id"].as_str()).bind(record["body"].to_string()).execute(&mut *db).await?;
        }
    }
    Ok(())
}
pub async fn pending(db: &mut SqliteConnection) -> DeployResult<Vec<Value>> {
    let rows = sqlx::query("SELECT kind,id,body FROM d1_pending ORDER BY kind,id")
        .fetch_all(db)
        .await?;
    rows.into_iter().map(|r| {
        let body: Option<String> = r.get("body");
        Ok(json!({"kind": r.get::<String,_>("kind"), "id": r.get::<String,_>("id"), "body": body.map(|b| serde_json::from_str::<Value>(&b)).transpose()?}))
    }).collect()
}
pub async fn seed(db: &mut SqliteConnection) -> DeployResult<Vec<Value>> {
    let mut result = Vec::new();
    for &(table, columns) in TABLES {
        let sql = format!(
            "SELECT CAST({} AS TEXT) AS id, {} AS body FROM {table}",
            columns[0],
            object(columns, "")
        );
        for row in sqlx::query(&sql).fetch_all(&mut *db).await? {
            result.push(json!({"kind":table,"id":row.get::<String,_>("id"),"body":serde_json::from_str::<Value>(&row.get::<String,_>("body"))?}));
        }
    }
    Ok(result)
}
pub async fn revision(db: &mut SqliteConnection) -> DeployResult<Option<String>> {
    Ok(
        sqlx::query_scalar("SELECT revision FROM d1_local WHERE singleton=1")
            .fetch_optional(db)
            .await?,
    )
}
pub async fn checkpoint(db: &mut SqliteConnection, revision: &str) -> DeployResult<()> {
    sqlx::query("INSERT INTO d1_local VALUES (1,?) ON CONFLICT(singleton) DO UPDATE SET revision=excluded.revision").bind(revision).execute(&mut *db).await?;
    sqlx::query("DELETE FROM d1_pending").execute(db).await?;
    Ok(())
}
pub async fn restore(db: &mut SqliteConnection, records: &[Value]) -> DeployResult<()> {
    // 恢复身份数据时丢弃短时状态，避免重放旧授权和在线租约。
    for table in [
        "sponsored_routes",
        "assist_codes",
        "qr_login_requests",
        "candidates",
        "events",
        "idempotency",
        "sessions",
        "challenges",
        "account_refresh_sessions",
        "tokens",
        "devices",
        "accounts",
        "invites",
        "instance",
        "rate_limits",
    ] {
        sqlx::query(&format!("DELETE FROM {table}"))
            .execute(&mut *db)
            .await?;
    }
    for &(table, columns) in TABLES {
        for record in records.iter().filter(|r| r["kind"] == table) {
            let body: Value =
                serde_json::from_str(record["body"].as_str().ok_or("D1 记录 body 无效")?)?;
            let values = columns
                .iter()
                .map(|c| format!("json_extract(?1,'$.{c}')"))
                .collect::<Vec<_>>()
                .join(",");
            sqlx::query(&format!(
                "INSERT INTO {table}({}) VALUES ({values})",
                columns.join(",")
            ))
            .bind(serde_json::to_string(&body)?)
            .execute(&mut *db)
            .await?;
        }
    }
    let instances: i64 = sqlx::query_scalar("SELECT count(*) FROM instance")
        .fetch_one(db)
        .await?;
    if instances != 1 {
        return Err("D1 快照缺少实例身份".into());
    }
    Ok(())
}
