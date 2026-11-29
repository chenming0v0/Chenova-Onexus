# Chenova-Onexus · 辰·枢纽

> 辰转星协议的后端。**两套并行实现，用户二选一**：
> 一套分布式铺在 Cloudflare（TypeScript），一套一键装进自己的 VPS（Rust 单二进制）。

本仓库是 [MoFo-Remote](https://github.com/chenming0v0/MoFo-Remote) 大仓库的子项目。

## 组成

```
cf-edge/   # 套件一·公益/分布式（TypeScript）：CF Workers API（账号、信令、寻址）+ D1/KV 存储
server/    # 套件二·一键全家桶（Rust 单二进制）：账号 + 信令 + 打洞协调 + 中继 + 风控，VPS 单实例
webui/     # 可选管理 Web UI：全家桶内嵌伺服；cf-edge 挂 CF Pages
tui/       # 全家桶的一键部署 TUI：装上软件 → 粘贴命令 → 回车 → 复制两项凭证回填客户端
```

## 两套怎么选

| | cf-edge（TypeScript） | all-in-one（Rust） |
|---|---|---|
| 部署位置 | Cloudflare 免费额度（Workers + D1/KV，10 万次/天） | 你自己的任意 VPS |
| 架构 | 分布式，控制面天然高可用 | 单实例，功能只做简单版 |
| 账号 | 用我们的公益账号，或自部署一套 | **整套在你服务器上，无需登录任何公益账号** |
| 密钥 | 服务器只发公钥材料 | 密钥自管，数据不过任何人手 |
| 中继 | 公益后端不提供中继 | 默认开启，为你自己 |

打洞协调永远需要原始 UDP，所以两套里真正「打洞」的部分都在独立服务上：cf-edge 套件由配套打洞服务器承担，all-in-one 就是它自己。

## M1 骨架状态

- API 契约：`api/openapi.yaml`（OpenAPI 3.1，cf-edge 与 server 的单一事实源）。
- `cf-edge/`：信令四端点 + 账号三端点 + 票据（HMAC）+ 限频 + D1 表结构；`npm ci && npx tsc --noEmit && npx vitest run && npx wrangler deploy --dry-run` 全绿。
- `server/`：axum + rustls HTTPS（加载 PEM 证书），同一套 API + 内存存储 + UDP STUN Binding 响应；`cargo fmt/clippy/test` 全绿。
- `tui/`：三步向导，生成自签证书与 `config.toml`，输出「URL + 证书指纹」两项凭证；也支持 `--noninteractive`。
- `webui/`：静态占位页（M4 实现管理功能）。

### 快速开始（all-in-one）

```bash
# 1. 生成证书与配置（交互向导，或非交互）
cargo run --manifest-path tui/Cargo.toml --release -- --output-dir deploy --host 203.0.113.7 --noninteractive

# 2. 启动服务
cargo run --manifest-path server/Cargo.toml --release -- --config deploy/config.toml

# 3. 查看证书指纹
cargo run --manifest-path server/Cargo.toml --release -- --config deploy/config.toml --print-fingerprint
```

## 一键部署公益后端（cf-edge）

推荐用 GitHub Actions，脚本会幂等创建 D1/KV、写回 `wrangler.jsonc`、执行 schema、配置票据密钥、部署并做 `/healthz` 冒烟。

1. 仓库 **Settings → Secrets and variables → Actions** 添加：
   - `CLOUDFLARE_API_TOKEN`（权限：Workers Scripts Edit、D1 Edit、Workers KV Storage Edit）
   - `CLOUDFLARE_ACCOUNT_ID`
   - `TICKET_SECRET`（32 字节以上随机串）
   （也兼容旧的 `CF_API_TOKEN` / `CF_ACCOUNT_ID` 名称）
2. 打开 **Actions → deploy-cf-edge → Run workflow**，可选 D1 区域（默认 `apac`）和自定义域名。
3. 部署完成后在 job 摘要里复制 Worker 地址，填到客户端「服务器 → 添加服务器」。

本地预检：`cd cf-edge && ./scripts/deploy-cf-edge.sh --dry-run`；本地真实部署需自行设置上述三个环境变量。

## 部署（全家桶）

1. 安装软件，打开 TUI；
2. 粘贴安装命令，回车；
3. 复制输出的两项凭证——**服务器 URL + 证书指纹**（自动生成的自签名证书，无域名也强制加密）；
4. 粘贴回 辰夕易达 客户端「高级 → 添加服务器」，填上你在这台服务器上的账号密码；
5. 之后你的设备走你自己的服务器：你自己的打洞服务 + 默认开启的中继。

客户端强制 HTTPS：明文连接一律拒绝；自签名证书靠指纹钉扎（TOFU）防中间人，有域名也可换 Let's Encrypt 证书。

## 公益后端

我们运营一套 cf-edge（日本）。它**只做打洞判定**：打洞失败不提供服务，也不提供中继；不承诺 SLA，可能很卡，但**永远不会收费**。

## 许可

AGPL-3.0。不接受外部 PR；不接受捐赠与赞助；本项目不会被收购。
