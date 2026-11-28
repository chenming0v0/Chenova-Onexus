# 更新记录 / Changelog

遵循 [Keep a Changelog](https://keepachangelog.com/zh-CN/1.1.0/) 格式，版本号遵循[语义化版本](https://semver.org/lang/zh-CN/)。

## [Unreleased]

### Added
- 仓库立项与目录骨架：`server`、`tui`。
- AGPL-3.0 许可证。
- 架构定案：控制面（CF Workers + D1/KV，`cf-edge/`）与数据面（Rust 打洞服务器，`server/`）物理分离。
- 用户账号体系归属 cf-edge：Workers API + D1/KV 免费存储，数据面零接触。

### Notes
- 尚未开始编码；功能范围见大仓库 PLAN.md（信令 / 打洞判定 / 可选中继 / 风控 / TUI）。
