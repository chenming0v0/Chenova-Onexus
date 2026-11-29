# Chenova-Onexus · 辰·枢纽

Onexus 提供 Cloudflare 与 Rust 自建两套控制面。Rust 版包含 HTTPS 账号、设备管理和会话协调，使用 SQLite 单实例存储；首版版本为 `0.1.0-control2.1`。API 的唯一说明见 [openapi.yaml](openapi.yaml)。Cloudflare 的部署入口位于 [cf-edge](cf-edge/)。

## 自建部署

下载与系统匹配的发布包及对应源码包，使用 `SHA256SUMS` 核对。Linux 包面向 Ubuntu 24.04 / glibc 2.39，Windows 包面向 Windows x64。编译和运行验收在 GitHub Actions 完成。

初始化一个私有状态目录，URL 填客户端实际使用的 IP 或域名，端口与监听端口保持一致：

```sh
./onexus-setup init --data-dir ./onexus-data --url https://203.0.113.10:8443 --bind 0.0.0.0:8443
./onexus-server serve --config ./onexus-data/config.json
```

Windows 使用 `onexus-setup.exe` 与 `onexus-server.exe` 执行相同参数。先使用运行服务的账户初始化目录，再以该账户启动。Linux 目录权限为 700、配置与私钥为 600；Windows 使用当前账户的私有 ACL。

初始化会生成自签名证书并输出两项凭证：服务器 HTTPS URL、叶证书 DER SHA-256 指纹。将两项凭证填入客户端服务器配置档，核对后信任。指纹可随时用以下命令重新显示：

```sh
./onexus-setup credentials --config ./onexus-data/config.json
```

默认启用邀请码注册，随机一次性邀请码保存在私有目录 `registration-invite.txt`。在服务器本机读取并通过可信渠道交给注册者；成功注册后邀请码不可再用。设置 `--registration open` 可显式开放注册，`--registration closed` 可关闭注册。账号属于当前自建实例。

服务只绑定 TLS。允许 TCP 8443 入站；浏览器打开同一 HTTPS URL 使用内嵌管理页面。自签名证书需要按部署指纹先完成信任确认。配置中的 `allowed_origins` 默认空，只允许同源网页；独立托管的页面须添加明确 HTTPS origin。

## 使用已有 CA 证书

提供完整 PEM 证书链和对应私钥，证书 SAN 必须包含 URL 的域名或 IP：

```sh
./onexus-setup init --data-dir ./onexus-data --url https://remote.example.com:8443 --bind 0.0.0.0:8443 --tls-cert ./fullchain.pem --tls-key ./privkey.pem
```

初始化会复制证书到私有目录，已有状态目录不会被覆盖。续证时先停止服务，备份完整私有目录，再将匹配的新证书链与私钥放入配置指定路径，恢复私钥权限后重启。采用证书 pin 的客户端需要重新核对新的 DER 指纹。当前工具不自动申请 ACME 证书。

## 独立 STUN 协调器

```sh
./onexus-server serve --mode coordinator --udp-bind 0.0.0.0:3478
```

允许 UDP 3478 入站。该模式只处理有限速和报文上限的 STUN Binding，不读取账号配置或数据库。控制面配置的 `stun_endpoints` 可填写已部署且对外可达的协调器，例如 `[{"host":"stun.example.com","port":3478,"transport":"udp"}]`，重启控制面后生效。

首版的 relay、带票据的 punch 分配、管理员 API、媒体传输尚未实现，能力响应对应为 false。会话批准表示控制面授权完成；设备间真正的端到端握手由 Ornova 执行。

## 运维与升级

服务停止后备份整个状态目录，包含配置、数据库及其 WAL 文件、证书和私钥。升级时保留状态目录，用新版本程序启动相同配置，数据库迁移会自动执行。每个数据库只允许一个服务进程。SIGINT / Ctrl+C 会给现有请求最多五秒退出时间。

查看 `onexus-server --help`、`onexus-setup --help` 与各子命令 `--help` 获取部署参数。构建提交、依赖与源归档摘要见发布包的 `build-info.json`；实际云端验收结果见 `verification.json`。

## 许可

自有代码为 AGPL-3.0-only。依赖许可与对应源码见 [LICENSES/README.md](LICENSES/README.md)。不接受外部 PR、捐赠、赞助或收购。
