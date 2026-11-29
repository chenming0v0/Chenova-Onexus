# 更新记录 / Changelog

遵循 [Keep a Changelog](https://keepachangelog.com/zh-CN/1.1.0/) 格式，版本号遵循[语义化版本](https://semver.org/lang/zh-CN/)。

## [Unreleased]

### Added
- 仓库立项与目录骨架：`server`、`tui`。
- AGPL-3.0 许可证。
- **M1 骨架实现**：
  - `api/openapi.yaml`：OpenAPI 3.1 契约，覆盖信令四端点与账号三端点。
  - `cf-edge`：CF Workers 信令/账号实现、HMAC 票据、滑动窗口限频、D1 五表 schema、vitest 单测。
  - `server`：Rust workspace（onexus-core / onexus-udp / onexus-server），axum 路由、rustls HTTPS、内存存储、STUN Binding 响应、8 个单元测试。
  - `tui`：ratatui 三步部署向导，rcgen 自签证书，输出 URL + 证书指纹两项凭证。
  - `webui`：静态占位页与 M4 需求清单。
  - CI：cf-edge 类型检查/单测/dry-run；server+tui 双 job 构建与 tag 发布。
- 架构定案：**两套后端并行**——cf-edge（TypeScript，CF Workers + D1/KV，公益/分布式）与 all-in-one（Rust 单二进制，VPS 一键全家桶：账号+信令+打洞+中继+风控）。
- 用户账号体系：cf-edge 套件跑 Workers + D1/KV；all-in-one 整套在用户自己服务器，无需登录公益账号。
- 可选管理 Web UI（`webui/`）：全家桶内嵌伺服，cf-edge 挂 Pages。
- 强制 HTTPS 定案：客户端拒绝明文；TUI 自动签发（ACME/自签名），「两项凭证」= URL + 证书指纹（TOFU 钉扎）。

### Fixed
- server 工作流补 tag 触发，打 `v*` 标签可正常产出 Release 资产。
- TUI 生成的证书相对路径按配置文件所在目录解析，README 快速开始路径可直接启动。
- 非交互 TUI 部署失败时返回非零退出码并输出具体原因。
- Release 资产同时包含 server 与 TUI 可执行文件及 SHA256SUMS。

### Notes
- M1 为骨架版本：账号与会话数据在 server 侧为内存态，重启即清；M2 再加 SQLite 落盘与中继。
