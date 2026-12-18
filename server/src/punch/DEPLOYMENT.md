# Rust 打洞签票和 UDP 地址探测

在同一 Onexus 实例中启用以下配置。环境变量优先于配置文件。HTTP 会话服务签发短期票据，UDP 监听器验票并返回探测请求的公网地址。

| 环境变量 | 配置字段 | 用途 |
|---|---|---|
| `PUNCH_BIND` | `punch_bind` | 独立的本地 UDP 监听地址，例如 `0.0.0.0:3479` |
| `PUNCH_PUBLIC_ENDPOINTS` | `punch_public_endpoints` | 一至四个公开地址，例如 `[{"host":"punch.example.com","port":3479,"transport":"udp"}]` |
| `PUNCH_TICKET_SECRET` | `punch_ticket_secret` | 至少 32 个随机字节，以无填充 base64url 编码 |

公开地址应映射到配置的监听端口，并与 TURN 监听及分配端口分开。三项配置生效且监听成功后，`GET /v0/capabilities` 的 `features.punch` 为真。普通 STUN 继续通过 `stun_endpoints` 配置。

设备使用自己的 Bearer 向已接受的会话申请 `punch_grants`。票据绑定设备、对端、会话、探测公钥和端点，有效期最多 30 秒，同时受原会话准入期限约束。客户端用同一个 UDP socket 完成 STUN 探测及后续 QUIC 握手。TURN 使用独立的媒体会话授权。
