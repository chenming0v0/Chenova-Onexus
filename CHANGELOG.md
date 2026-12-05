# 更新记录 / Changelog

## 待发布 · 任务76

- 自建默认启用 webrtc-rs TURN 0.17.3，增加会话绑定凭据、真实UDP配额/限速、公开目标限制及撤销回收，保持双方媒体续租。
- 增加中继配置、未校验注册表、凭据签发/撤销四个OpenAPI操作，两后端与WebUI同步。
- 增加交互部署向导、首次账号、失败重试、已有配置修改与备份，以及可迁移的CF两段部署文件。
- 增加独立aioice标准客户端、真实PTY部署与WebUI身份切换的GitHub云端验收入口；本改动运行结果待云端验收。

## [0.1.0-control2.1] — 2026-11-29

### Added

- Rust workspace、onexus-server 与 onexus-setup 部署 CLI。
- HTTPS-only 控制面、SQLite 版本迁移、Argon2id 密码哈希及账号/设备分离凭据。
- 设备 Ed25519 挑战、归属管理、租约、会话批准、有限邮箱、候选交换与幂等重试。
- 自签名/已有 CA 证书初始化、私有状态权限、一次性邀请码和 DER SHA-256 指纹输出。
- 独立有限速 STUN Binding 协调器与构建期内嵌 Web UI。
- Linux/Windows 云端编译、真实 HTTPS/UDP 验证、源归档与 SHA256SUMS 打包工作流。

### Notes

- 首版未提供 relay、管理员 API、媒体、ACME 自动签发；能力响应据实标明。
- 运行验证由 GitHub Actions 执行，发布状态以对应提交的流水线结果和 verification.json 为准。
