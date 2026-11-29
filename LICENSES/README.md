# 许可与对应源码

Onexus 自有源码及 Ornova 使用 AGPL-3.0-only，完整文本位于发布包根目录 LICENSE。修改后经网络提供服务时，应按许可证第 13 节向用户提供对应源码。

CI 根据实际 Cargo.lock 与 cargo metadata 生成 dependencies.json，并复制每个 Rust 依赖的 LICENSE、LICENCE、COPYING、NOTICE 等原文至本目录的依赖子目录。依赖保留原许可，不改为 AGPL。SQLite 相关源码和声明随其 Rust 绑定依赖一起归档。

每个平台的 source.tar.gz 包含本仓源码、构建与验证脚本、Cargo.lock、正式 OpenAPI、Web UI，以及 cargo vendor 生成的所有 Rust 依赖源码和相对路径配置；CI 会用离线 metadata 检查归档依赖解析。build-info.json 记录提交、锁文件摘要、协议 Git revision 与源归档摘要。发布时请将可执行包与对应源归档同时提供。
