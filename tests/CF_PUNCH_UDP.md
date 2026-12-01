# CF HTTPS → Rust UDP 云端集成

入口：`.github/workflows/cf-punch-udp-control2.yml`，workflow 名称 `CF to Rust UDP control2`，job `cf-punch-udp`。dev/main 推送、同仓 dev→main PR 与这两个分支上的手动运行都会触发真实 GitHub-hosted Ubuntu 验证。主任务统一推送后执行。

## 实际链路

1. 复用已有 Node 24.22.3、npm 11.19.1、Rust 1.100.1 与已提交锁文件，通过 `npm ci` 安装固定 Wrangler/Miniflare/workerd，并构建同一 checkout 的 Rust 二进制。
2. 在云端临时目录创建 Wrangler 本地配置、`.dev.vars` 随机测试密钥和 D1，应用仓内全部迁移。运行真实 `cf-edge/src/index.ts`，HTTPS origin 是本地回环地址；临时配置启用 Worker 源码所需的 `nodejs_compat`。Wrangler 使用 `dev --local`，证书来自同一轮 Rust setup。
3. 通过 CF HTTPS 注册账号与三个 Ed25519 设备，完成设备挑战签名。两个设备建立并批准主会话，第三个设备用于越权对照。审批前签票得到 409，非参与设备及跨会话申请得到 404。
4. CF `punch_grants` 返回的原始 ticket 放入标准 STUN Binding Request 的 USERNAME，带四字节 padding、随机 transaction 和正确 FINGERPRINT；从同一个 UDP socket 发往 grant 返回的 endpoint。
5. Rust 真实监听离线验票。校验响应来源 endpoint、Binding Success、长度、magic cookie、transaction、XOR-MAPPED-ADDRESS 的 IPv4 与端口；只收到任意数据包不能判为成功。
6. 使用同一张 CF 票据验证错误公开端点、篡改 MAC、篡改 device claim 静默拒绝，然后原票在合法端点恢复成功。等待原票自然到期，确认静默拒绝，再向 CF 申请新票恢复成功。
7. 第二个 Rust 监听开始时只认可自己的公开端点，拒绝发给它的主端点票据；最终将其测试配置公开身份改成主端点，通过目标设备向 CF 新签发的票据确认该监听可成功验票。默认场景前后 CF 均保持 `features.punch=false`、`features.relay=false`、普通 STUN 端点为空。

`server/src/api/punch.rs` 当前为 503 stub，签票始终来自 CF。Python 中的 Ed25519 签名只用于设备注册，punch 票据不由 Python 签发。篡改案例保留原 CF MAC 或翻转 MAC 位，不重新签票。过期案例使用真实时钟，不写库修改会话状态。

这是控制面签票到独立 UDP 验票服务的跨实现验收。正式实例的 punch 能力继续关闭；Oreach/Ornova 携票客户端、QUIC/TLS 与媒体端到端验收由对应客户端任务完成。

## 运行与证据

集成脚本只允许 `GITHUB_ACTIONS=true`、`RUNNER_ENVIRONMENT=github-hosted` 的 Linux。构建和服务运行均在真正云端进行；不要在本机伪造环境变量运行。

```bash
timeout --signal=TERM --kill-after=40s 240s \
  python -B tests/cf_punch_udp.py --binaries target/release \
  --evidence artifacts/cf-punch-udp/evidence.json
```

JSON 包含 run ID/attempt、checkout HEAD、事件 SHA/源 SHA、源码和二进制 SHA-256、锁定的运行时版本以及各阶段状态。CF HTTP 原始响应、票据、STUN 请求/响应均仅保存 hash；设备与会话仅保存 hash。票据签发阶段与 UDP 阶段的 `ticket_sha256` 可直接关联。到期时间、transaction ID、回环 endpoint 和 mapped endpoint 是可审计的去敏数据。

每个阶段开始和结束都会落盘，失败会记为 `failed` 并以非零退出码使 job 失败；未执行阶段保留 `pending`。artifact 只上传 `evidence.json`，不包含账号口令、bearer、票据、共享密钥、D1 数据、私钥、配置或原始运行日志。

Wrangler/workerd 与 Rust 均使用独立进程组。启动、HTTP、UDP、命令和过期等待有界；成功、异常及 SIGTERM 均进入清理，先 TERM、最多等待 5 秒，再 KILL 整个进程组并有界回收。workflow 还有 240 秒场景截止、40 秒清理宽限与 45 分钟 job 上限；清理宽限覆盖三个进程组各最多 10 秒的回收。现有 CF 与 Rust 测试 workflow 保持原有运行方式。

本机可做纯 Python AST、内存报文与 JSON 证据校验；这些检查不能替代此云端真实链路的运行结果。

## 隔离实例的显式 opt-in 回归

默认命令与既有 workflow 继续断言前后 `features.punch=false`。需要验证开启态时，在 GitHub-hosted 环境额外运行以下命令，使用独立证据路径：

```bash
timeout --signal=TERM --kill-after=40s 240s \
  python -B tests/cf_punch_udp.py --binaries target/release \
  --enable-punch --evidence artifacts/cf-punch-udp-optin/evidence.json
```

`--enable-punch` 只向本次临时 Wrangler `dev --local` 命令加入 `--var PUNCH_ENABLED:true`，真实 Worker 读取该 binding。端点和共享随机密钥仍由原隔离运行设施配置，D1 迁移和 Rust 命令保持原调用。capabilities 的开启断言取自实际 HTTPS 响应，签票、UDP 正反向对照和清理沿用全部原场景。`runtime_start.punch_opt_in` 记录本次输入，前后能力阶段记录实际响应的 punch 值；默认证据与 opt-in 证据分别留存。

配置矩阵用例为 `cf-edge/test/punch-capabilities.spec.ts`，由现有 `CF control2` workflow 的 `npm run test:runtime` 自动收集。需要定向执行时，先按该 workflow 准备固定依赖并运行 `npm run types`、`npm run contract:compile`、`npm run typecheck`，再在 `cf-edge` 执行：

```bash
npm run test:runtime -- test/punch-capabilities.spec.ts test/punch.spec.ts test/punch-ticket.spec.ts
```

这些 workerd 用例通过真实 Worker 路由、D1 和 KV 校验开关、配置优先级、密钥、普通 STUN 隔离及真实签票。仓库部署配置未设置 `PUNCH_ENABLED`；正式实例开启须另行完成客户端云端端到端验收。配置规则见 `cf-edge/DEPLOYMENT.md`。
