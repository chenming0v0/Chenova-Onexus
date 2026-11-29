# 许可与对应源码

Onexus 自有源码及 Ornova 使用 AGPL-3.0-only，完整文本位于发布包根目录 LICENSE。修改后经网络提供服务时，应按许可证第 13 节向用户提供对应源码。

CI 根据实际 Cargo.lock 与 cargo metadata 生成 dependencies.json，并复制每个 Rust 依赖的 LICENSE、LICENCE、COPYING、NOTICE 等原文至本目录的依赖子目录。依赖保留原许可，不改为 AGPL。SQLite 相关源码和声明随其 Rust 绑定依赖一起归档。

每个平台的 source.tar.gz 包含本仓源码、构建与验证脚本、Cargo.lock、正式 OpenAPI、Web UI，以及 cargo vendor 生成的所有 Rust 依赖源码和相对路径配置；CI 会用离线 metadata 检查归档依赖解析。build-info.json 记录提交、锁文件摘要、协议 Git revision 与源归档摘要。发布时请将可执行包与对应源归档同时提供。

任务76固定新增运行依赖：`turn=0.17.3`、`stun=0.17.3`、`webrtc-util=0.17.3`（MIT OR Apache-2.0）、`dialoguer=0.12.0`（MIT）、`async-trait=0.1.89`（MIT OR Apache-2.0）。TURN/STUN来源为 [webrtc-rs官方仓](https://github.com/webrtc-rs/webrtc)，对应发布源码通过 `https://crates.io/api/v1/crates/<name>/<version>/download` 获取；运行依赖完整源码继续由云端cargo vendor纳入对应源归档。

独立云端验证客户端 [aioice 0.10.2](https://pypi.org/project/aioice/0.10.2/) 为BSD-3-Clause，PTY驱动 [pexpect 4.9.0](https://pypi.org/project/pexpect/4.9.0/) 为ISC，仅测试使用，不打进服务二进制。此目录保存固定库许可原文及SHA-256声明；其完整发布源码由云端测试源码归档步骤保存。网页图形沿用仓内HTML/CSS，无新增外部图片、字体或AI生成资产。

`Cargo.lock`须由真正GitHub云端按精确manifest生成后回填，再执行现有`--locked`门禁；本任务没有本机依赖解析或构建产物。Linux标准客户端和交互向导报告、两平台WebUI状态报告随二进制包归档；`build-info.json`列出实际TURN相关依赖。
