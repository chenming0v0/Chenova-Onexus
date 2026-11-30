# CF 控制面部署

本包版本 `0.1.0-control2.1`，接口唯一契约为包内 `openapi.yaml`。部署前验收云端 CI 的 workerd+D1 与契约检查记录。Worker 公开提供 `GET /openapi.yaml`，由 CI 从仓库根目录唯一正式契约生成；官方 API origin 为 `https://p2p.chenl.ing`。

官方实例将 `REGISTRATION_MODE` 设为 `open`，复用实现内置的注册每 IP 5 次/小时及登录每 IP 60 次/分钟、每 IP+用户名 10 次/分钟限制，供客户端自助创建账号。其余自建实例可自行选用 `closed`、`invite` 或 `open`。

1. 手动创建专用 D1 和可选公开配置 KV，填入 `wrangler.jsonc` 的 `env.control2` 对应资源 ID。全零 ID 为占位，不可用于部署；关闭 D1 read replication，鉴权查询使用 primary。
2. 将 `PUBLIC_ORIGIN` 设置为实际 HTTPS origin，不含路径或尾斜线，并配置对应 Worker route。`CORS_ORIGINS` 默认为空；跨域 Pages 管理页须填完整 HTTPS origin，多个用逗号分隔。
3. 默认 `REGISTRATION_MODE=closed`。设为 `invite` 并预置邀请码摘要后启用邀请注册；只有显式 `open` 才开放注册。`invites` 保存 `SHA256(邀请码 UTF-8)`、Unix 秒 `expires_at`，`consumed_by/consumed_at` 置 NULL。邀请码须由安全随机数生成，至少 16 个字符；一次消费。不要将邀请明文写入仓库或制品。
4. 云端固定 Node `24.22.3` / npm `11.19.1`，包目录执行 `npm ci`。升级时先暂停旧 Worker 写入，再执行 `npx --no-install wrangler d1 migrations apply DB --env control2 --remote`，`0002_transport_identity.sql` 会清除旧 ornova/0.1 短时会话/事件并保留账号、设备和有效幂等记录，客户端需重开协调会话。再由部署负责人执行 `npx --no-install wrangler deploy --env control2`。交付 CI 仅 dry-run，不执行这两个远程操作。
5. 可将 `webui/` 原样部署至 Pages。Rust 内嵌须一起提供 `index.html`、`style.css`、`app.js`、`operations.js`、`openapi.yaml`；静态文件不得注入脚本或跨域 Cookie。Pages 的 `_headers` 提供 CSP，Rust 可复用相同响应策略。
6. 无参数运行 `onexus-setup` 可生成两段部署命令；第二段输出可整体搬迁的CF源码、WebUI及真实资源配置，执行 `bash deploy.sh` 前审查内容。首次资源创建段包含D1、KV和Pages项目，Pages生产分支为main2。命令只在已授权GitHub云端执行。
7. 中继注册表由KV的 `relay_registry` 键提供，内容为 `{"items":[]}` 或正式OpenAPI的 `RelayRegistryEntry` 数组。用 `wrangler kv key put relay_registry --path relay-registry.json --binding PUBLIC_CONFIG --env control2 --remote` 发布；条目始终未校验，CF不处理TURN或媒体转发。
8. 公共配置可在 KV 的 `public` 键设置 JSON `stun_endpoints`，每项遵循正式契约 `UdpEndpoint`。该配置只读，不能改变账号权限或启用 relay。没有此键时返回空列表。

密码使用 scrypt `N=32768,r=8,p=3,maxmem=64MiB`。账号部署应采用可承受该成本的 Workers 套餐；上线前在专用 staging 测量密码请求 CPU 和内存，不能用降低哈希成本适配免费预算。CI 的 workerd 运行成功不替代部署 CPU 测量。

运行资源上限：每账号 20 个未过期账号 token、10 台有效设备、3 个未消费挑战；每设备 10 个 pending、400 个保留会话、600 条幂等记录及 128 条邮箱事件；每账号最多 2000 个保留会话、6000 条幂等记录。创建事务回收到期记录并检查总量，D1 cron 每 5 分钟最多 8 轮、每表每轮 200 行继续清理，实际鉴权和秘密返回同时检查 TTL。监听和轮询窗口均需用户触发。

`corresponding-source.tar.gz` 提供本包对应源码；运行依赖为 Workers/Node 标准 API。构建工具具体版本与许可元数据保存在 `package-lock.json` 和对应 npm 包。发布时保留本包许可证、NOTICE 和源码归档。

共享 staging 用例在隔离测试环境执行：先 `npm run contract:compile`，再设置 `ONEXUS_BASE_URL` 后执行 `node scripts/smoke.mjs`。邀请模式还需两个独立的 `ONEXUS_INVITE_1/2`。同一脚本可指向 CF 或 Rust；会创建两个测试账号并在结束时撤销设备及账号会话，账号记录由测试环境负责人管理。
