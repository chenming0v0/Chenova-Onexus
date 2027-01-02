# Rust + Cloudflare D1 + Docker

客户端直接访问自有服务器上的 Rust HTTPS API。Cloudflare 只提供 D1 数据库，无需部署 Worker、Durable Object 或 KV。默认 Compose 启动单实例控制面，使用现有 Rust API、WebUI 和客户端服务器配置档。

## 数据分工与请求数量

| 数据或操作 | 处理位置 | D1 访问 |
| --- | --- | --- |
| 账号、密码哈希、设备身份及撤销状态、凭据哈希、邀请码、实例身份 | D1 持久化，本地 SQLite 保存工作副本 | 每次发生变更的事务一次写入 |
| 设备心跳、在线租约、邮箱轮询、候选地址、短期会话、媒体续租、限频 | Rust 本地 SQLite | 无持久数据变更时为零 |
| 读取账号、设备、会话 | 本地工作副本 | 无持久数据变更时为零 |
| 过期凭据清理 | Rust 定时清理 | 有凭据被删除时合并写入 |
| 启动 | 核对 D1 版本，必要时恢复 | 一次版本查询；恢复时每 200 条记录一页，并复核版本 |

例如 100 台设备每 30 秒心跳、每 2 秒轮询，在没有账号或凭据变更时，这些请求全部由自有服务器承担，不产生 D1 请求。D1 REST API 仍受 [Cloudflare API 限流](https://developers.cloudflare.com/fundamentals/api/reference/limits/) 约束；部署前应按注册、登录和设备管理的实际峰值评估容量。

长期数据以 `onexus_records(kind,id,body)` 存储；`onexus_head` 保存 schema 版本、提交版本和最近一个变更批次。数据库触发器在单条带版本比较的 UPDATE 内应用整个批次，设备撤销与对应凭据删除原子生效。存储规模随现存记录增长，不保留无限变更历史。单批序列化数据上限为 1 MB。

Rust 在 D1 确认成功、本地事务提交后才返回成功。网络超时或响应丢失时先返回 503、停止接收业务，再优雅退出；Compose 重启后核对远端版本并恢复。恢复时保留账号、设备和凭据，清除短期会话、在线状态和邮箱；客户端重新建立在线租约与连接。单机正常重启且版本一致时沿用本地运行状态。

同一个 D1 数据库只运行一个 Rust 实例，升级采用停止旧实例、启动新实例的方式。版本检查能阻止旧副本覆盖新提交，但不提供多副本在线状态同步。运行期间通过 Rust API 修改数据，不直接编辑 D1 表。

## 部署

1. 创建独立 D1 数据库（需要 Node.js 与 Wrangler，仅用于初始化数据库）：

   ```sh
   npx wrangler d1 create onexus-rust
   cp deploy/d1/wrangler.example.jsonc deploy/d1/wrangler.jsonc
   ```

   将返回的数据库 UUID 填进 `deploy/d1/wrangler.jsonc`，执行：

   ```sh
   npx wrangler d1 execute onexus-rust --config deploy/d1/wrangler.jsonc --remote --file deploy/d1/schema.sql
   ```

2. 创建具有目标账户 **Account / D1 / Edit** 权限的 API Token，保存到 `deploy/secrets/cloudflare-api-token`。在 Linux 上让容器 UID 10001 可以读取该文件，并限制其他用户访问：

   ```sh
   mkdir -p deploy/secrets
   # 使用编辑器把 Token 写入 deploy/secrets/cloudflare-api-token
   sudo chown 10001:10001 deploy/secrets/cloudflare-api-token
   sudo chmod 600 deploy/secrets/cloudflare-api-token
   cp deploy/.env.example deploy/.env
   ```

   编辑 `.env`，填入客户端实际访问的 HTTPS origin、账户 ID 与数据库 UUID。Token 通过 Compose secret 挂载，不放入环境变量、镜像或配置内容。

3. 在 Onexus 根目录用 Python 3 同步接口契约，然后启动容器。超仓检出会读取同级的 `../openapi.yaml`，单独检出 Onexus 会从 MoFo-Remote 读取此版本固定的契约提交。需要复现指定版本时，可通过 `OPENAPI_SOURCE_REF` 指定超仓提交。

   ```sh
   python3 scripts/fetch_openapi.py
   docker compose --env-file deploy/.env -f deploy/compose.yaml up -d --build
   docker compose --env-file deploy/.env -f deploy/compose.yaml logs onexus
   ```

   容器首次启动自动在持久卷的 `/var/lib/onexus/state` 初始化配置、自签名证书、SQLite 工作库和一次性注册邀请码。日志显示服务器 URL 与证书指纹。默认仅开放 TCP 8443；客户端添加这个服务器并核对证书指纹。

4. 在受信任的管理终端读取首次注册邀请码：

   ```sh
   docker compose --env-file deploy/.env -f deploy/compose.yaml exec onexus cat /var/lib/onexus/state/registration-invite.txt
   ```

   使用该码注册首个账号。健康检查通过本机 HTTPS `/v0/health` 完成。

容器以 UID/GID 10001 运行，根文件系统只读，状态目录可写。SIGTERM 和 Ctrl+C 都会触发优雅退出。`docker compose down` 保留数据卷；日常升级保留该卷。

## 证书和 TURN

使用已有 CA 证书时，在首次启动前给 Compose 添加只读证书挂载，并设置 `ONEXUS_TLS_CERT` 与 `ONEXUS_TLS_KEY` 为容器中的文件路径。初始化会复制证书到状态目录；更换证书按根 README 中的续证流程执行。已经存在配置时，修改初始化环境变量不会重写现有配置。

需要内置 TURN 时，在首次启动前设置 `ONEXUS_PUBLIC_IPV4`，并映射 UDP 3478 和 UDP 49152–49279；公网防火墙和 NAT 使用相同端口。已有实例需停止服务后修改状态目录的配置。中继、打洞和媒体流量都由自有服务器处理，D1 不参与数据转发。

## 已有 Rust 实例接入

先停止服务并备份状态目录。在 `config.json` 增加：

```json
{
  "d1": {
    "account_id": "32位账户ID",
    "database_id": "数据库UUID",
    "api_token_file": "/run/secrets/cloudflare_api_token"
  }
}
```

这段内容合并到现有配置对象。也可像 Compose 一样同时设置 `ONEXUS_D1_ACCOUNT_ID`、`ONEXUS_D1_DATABASE_ID`、`ONEXUS_D1_API_TOKEN_FILE`，环境变量优先。

空 D1 的首次启动会原子导入本地长期数据；超过 1 MB 的首次导入会明确失败，需要另行分批迁移，不能直接用于大库搬迁。D1 已有数据时，空白本地实例可恢复；带有另一实例账号的本地库会拒绝自动合并。首次导入响应丢失后，使用原状态目录重启可恢复。

原有 `cf-edge` Worker 的表结构、密码实现和官方扫码登录流程与 Rust 自建后端不同。这是 Rust 自建模式的 D1 部署入口，不能直接绑定旧 Worker 数据库替换线上官方服务；已有 Worker 用户迁移需单独转换与验证。

## 备份、恢复与故障处理

D1 保存长期数据；仍应备份本地状态卷以保留 TLS 私钥、配置和当前会话状态。D1 Token 由密钥文件单独管理。

丢失本地工作库时，在旧服务完全停止后，使用新状态目录指向原 D1。服务会恢复账号、设备和凭据；新实例配置中的邀请码会追加到 D1，已使用的邀请码不会恢复成可用。证书变化时客户端需重新核对指纹。

D1 不可达时启动失败；运行中未发生持久变更的请求继续由本地处理。持久化失败会返回 503 并退出，由 Compose 重启；检查日志中的 HTTP 状态、Token 权限、数据库 ID 和 API 配额。客户端对响应不确定的操作应先重新读取状态再决定是否重试。

不要在 D1 模式启用后删除 `d1` 配置继续写同一个工作库，也不要在运行期间修改 D1。需要切回纯 SQLite 时，先停止服务并规划数据迁移。

## 验证

```sh
python3 scripts/fetch_openapi.py
cargo test --locked --workspace
cargo clippy --locked --workspace --all-targets
cargo fmt --all -- --check
docker build -t onexus-rust-d1:review .
python tests/docker_smoke.py onexus-rust-d1:review
```

D1 测试使用 HTTP 模拟服务执行真实 SQLite schema 与触发器，覆盖心跳和邮箱零远端请求、撤销原子性、恢复、版本冲突及业务回滚。容器测试覆盖非 root 初始化、HTTPS 健康检查、持久卷重启与 SIGTERM。真实 Cloudflare 账户上的 Token 权限、API 响应和网络可达性需在部署环境验收。
