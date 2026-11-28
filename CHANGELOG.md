# 更新记录 / Changelog

遵循 [Keep a Changelog](https://keepachangelog.com/zh-CN/1.1.0/) 格式，版本号遵循[语义化版本](https://semver.org/lang/zh-CN/)。

## [Unreleased]

### Added
- 仓库立项与目录骨架：`server`、`tui`。
- AGPL-3.0 许可证。
- 架构定案：**两套后端并行**——cf-edge（TypeScript，CF Workers + D1/KV，公益/分布式）与 all-in-one（Rust 单二进制，VPS 一键全家桶：账号+信令+打洞+中继+风控）。
- 用户账号体系：cf-edge 套件跑 Workers + D1/KV；all-in-one 整套在用户自己服务器，无需登录公益账号。
- 可选管理 Web UI（`webui/`）：全家桶内嵌伺服，cf-edge 挂 Pages。
- 强制 HTTPS 定案：客户端拒绝明文；TUI 自动签发（ACME/自签名），「两项凭证」= URL + 证书指纹（TOFU 钉扎）。

### Notes
- 尚未开始编码；功能范围见大仓库 PLAN.md（信令 / 打洞判定 / 可选中继 / 风控 / TUI）。
