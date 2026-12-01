# 打洞票据与独立 UDP 服务

CF 只签发短效授权票据，Rust UDP 服务离线验证 HMAC 后返回 STUN 公网映射地址。现有 Oreach 尚未接入携票探测，因此两端 `features.punch` 均保持 `false`。普通 `stun_endpoints` 继续服务现有无票 STUN 客户端。

## 配置

| 位置 | 环境变量 | JSON 配置字段 | 含义 |
|---|---|---|---|
| CF | `PUNCH_UDP_ENDPOINTS` | 不适用 | 1～4 个公开验票端点，形如 `[{"host":"punch.example.com","port":443,"transport":"udp"}]` |
| CF | `PUNCH_TICKET_SECRET` | 不适用 | 规范无填充 base64url，解码后至少 32 字节 |
| Rust | `PUNCH_BIND` | `punch_bind` | 本机 UDP 监听地址，如 `0.0.0.0:3479` |
| Rust | `PUNCH_PUBLIC_ENDPOINTS` | `punch_public_endpoints` | 本实例代表的公开验票身份集合，1～4 项，形状同 CF 的端点 |
| Rust | `PUNCH_TICKET_SECRET` | `punch_ticket_secret` | 与签发方共享的密钥；通过部署的 secret 注入机制配置 |

Rust 环境变量覆盖对应 JSON 字段；开启 punch 时三个字段必须完整配置。旧配置不含这些字段时仍关闭 punch。公开集合只列本实例负责的身份；验票要求票内至少一个完整端点与该集合匹配，不以监听网卡 IP 或内部端口代替公开身份。

CF 未设置 `PUNCH_UDP_ENDPOINTS` 时读取 KV `PUBLIC_CONFIG` 的 `public.punch_endpoints`。`public.stun_endpoints` 只用于普通 STUN，不能回退成验票服务。公开配置示例：

```json
{
  "stun_endpoints": [{"host":"stun.example.com","port":3478,"transport":"udp"}],
  "punch_endpoints": [{"host":"punch.example.com","port":443,"transport":"udp"}]
}
```

相比任务 180 的旧配置，必须把验票端点迁到 `PUNCH_UDP_ENDPOINTS` 或 `public.punch_endpoints`，保留 `public.stun_endpoints` 给普通 STUN。密钥缺失、过短、编码非规范、端点为空或没有可装入报文预算的端点时，签票返回 `503 PUNCH_UNAVAILABLE`；能力不因此打开。

## 监听和端口映射示例

自建实例保留默认 TURN `0.0.0.0:3478`，另将 punch 监听设为 `0.0.0.0:3479`。在云端路由器或容器网络中，将 `punch.example.com:443/UDP` 映射到实例的 3479/UDP。CF 端点与 Rust `PUNCH_PUBLIC_ENDPOINTS` 都填公开的 DNS 名、端口 443、transport udp。私网监听如 `10.0.0.5:3479` 也使用相同公开身份。

不要让 punch 监听占用 TURN 的监听或分配端口。配置检查会拒绝已知冲突，部署 `check` 同时持有监听 socket，启动则在宣告启用前完成 punch bind。绑定失败会令启动命令失败。上述网络映射与运行验收在云端完成。

## 后续客户端接入契约

1. 已批准会话、仍有效的原始准入期限内，通过设备 Bearer 调用 `POST /v0/sessions/{session_id}/punch_grants`，提交规范 32 字节 Ed25519 probe 公钥。准入已清理或过期返回 410；媒体续租不延长准入。
2. 响应的 `ticket` 保留 v1 全部安全字段与 HMAC-SHA256；票内 `eps` 与 `udp_endpoints` 一致。端点按配置顺序确定性选取子集，不符合包长预算的条目跳过。
3. 使用同一个待交给 QUIC 的 UDP socket 向返回的端点发送 STUN Binding Request：20 字节头、USERNAME 属性携完整 ASCII 票据、四字节 padding、末尾标准 FINGERPRINT。总长必须不超过 576 字节，即 `20 + 4 + ceil(ticket_utf8_bytes/4)*4 + 8 <= 576`。
4. 核验响应 transaction ID 和 XOR-MAPPED-ADDRESS，形成候选；后续对等探测和身份/媒体授权仍走现有 Ornova QUIC/TLS 路径。UDP 服务只验证票据 HMAC，不转发媒体，也不授予中继权限；`relay_allowed` 恒 false。
5. 补齐 Oreach/Ornova 携票调用与云端端到端验收后，再评估启用能力标志。本次保持原普通 STUN 发现路径。

测试共用 `tests/fixtures/punch.json`，它由 `scripts/verify_openapi.py --sync` 使用公开测试密钥 `bytes(range(32))` 生成，包含完整 FINGERPRINT 数据报；测试密钥不得用于部署。CF/Rust CI 分别签发和验票，同一组字节向量可定位跨语言漂移。
