# Chenova-Onexus · 辰·枢纽

Onexus 是 Rust 编写的 HTTPS 账号、设备和会话协调服务。自建实例可启用标准 TURN/UDP 中继及携票 STUN。接口契约见 [超仓 OpenAPI](https://github.com/chenming0v0/MoFo-Remote/blob/dev/openapi.yaml)。本仓不跟踪它，构建前由 `scripts/fetch_openapi.py` 同步到根目录。历史 Workers 实现保存在 [bak 分支](https://github.com/chenming0v0/Chenova-Onexus/tree/bak/cf-edge)。

推荐将高频状态通信留在自有服务器的部署方式见 [Rust + D1 + Docker](deploy/README.md)：Rust 承担 API、心跳和会话协调，D1 保存长期数据，正常心跳与邮箱轮询不访问 Cloudflare。

密码登录和扫码领取默认签发 12 小时短效访问令牌与 30 天长效刷新凭据（同时兼容 `Prefer: persistent-session` 头）；每次使用刷新凭据换取新的 12 小时访问令牌后，刷新凭据再延长 30 天。退出会撤销该次登录的凭据。升级服务时，已有访问令牌按原期限生效；下一次登录即可获得 30 天刷新凭据。

## 云端测试与打包

[01 · 自动化测试](.github/workflows/ci.yml) 在 `dev` 推送时使用 Linux 运行 Rust 测试、接口与迁移核对、HTTPS 与 UDP、管理页和部署向导测试。手动运行时额外验证 TURN 收发、续租、撤销和断流。依赖锁更新通过维护任务手动执行。

[02 · 构建后端与容器镜像](.github/workflows/build.yml) 由版本标签或手动运行生成发行包。Linux、Windows 和容器镜像分别上传。容器镜像可用 `docker load -i onexus-linux-amd64.tar.gz` 载入。

## 自建部署

下载与系统匹配的发布包及对应源码包，可按发布页核对文件大小。Linux 包面向 Ubuntu 24.04 / glibc 2.39，Windows 包面向 Windows x64。编译和运行验收在 GitHub Actions 完成。

无参数运行 `./onexus-setup` 进入交互向导：配置 HTTPS 和公网 IPv4、导入证书或自动生成自签名证书、隐藏输入首次账号密码、检查端口并启动。已有部署可核验账号或修改实际中继配置、注册模式及注册表，保存时备份原配置。

自动化初始化示例（将环境变量设为真实部署地址）：

```sh
./onexus-setup init --data-dir ./onexus-data --url "$ONEXUS_HTTPS_ORIGIN" --relay-ip "$ONEXUS_PUBLIC_IPV4" --bind 0.0.0.0:8443
./onexus-server check --config ./onexus-data/config.json
./onexus-server serve --config ./onexus-data/config.json
```

Windows 使用 `onexus-setup.exe` 与 `onexus-server.exe` 执行相同参数。先使用运行服务的账户初始化目录，再以该账户启动。Linux 目录权限为 700、配置与私钥为 600；Windows 使用当前账户的私有 ACL。

初始化会生成自签名证书并输出两项凭证：服务器 HTTPS URL、叶证书 DER SHA-256 指纹。将两项凭证填入客户端服务器配置档，核对后信任。指纹可随时用以下命令重新显示：

```sh
./onexus-setup credentials --config ./onexus-data/config.json
```

默认启用邀请码注册，随机一次性邀请码保存在私有目录 `registration-invite.txt`。在服务器本机读取并通过可信渠道交给注册者；成功注册后邀请码不可再用。设置 `--registration open` 可显式开放注册，`--registration closed` 可关闭注册。账号属于当前自建实例。

服务只绑定 TLS。默认中继使用 UDP 3478 与 UDP 49152–49279 分配范围，另需允许 HTTPS TCP 8443 入站；NAT 使用相同端口映射。只需控制面时初始化显式使用 `--no-relay`。浏览器打开同一 HTTPS URL 使用内嵌管理页面。自签名证书需要按部署指纹先完成信任确认。配置中的 `allowed_origins` 默认空，只允许同源网页；独立托管的页面须添加明确 HTTPS origin。

## 使用已有 CA 证书

提供完整 PEM 证书链和对应私钥，证书 SAN 必须包含 URL 的域名或 IP：

```sh
./onexus-setup init --data-dir ./onexus-data --url "$ONEXUS_HTTPS_ORIGIN" --relay-ip "$ONEXUS_PUBLIC_IPV4" --bind 0.0.0.0:8443 --tls-cert ./fullchain.pem --tls-key ./privkey.pem
```

初始化先在独立私有暂存目录完成证书与数据库，再公开状态目录；普通失败可原路径重试，已有部署不会覆盖。异常断电可能留下同级 `.onexus-init-*` 私有目录，可由操作者核对后清理。续证时先停止服务，备份完整私有目录，再将匹配的新证书链与私钥放入配置指定路径，恢复私钥权限后重启。采用证书 pin 的客户端需要重新核对新的 DER 指纹。当前工具不自动申请 ACME 证书。

## 独立 STUN 协调器

```sh
./onexus-server serve --mode coordinator --udp-bind 0.0.0.0:3478
```

允许 UDP 3478 入站。该模式只处理有限速和报文上限的 STUN Binding，不读取账号配置或数据库。控制面配置的 `stun_endpoints` 可填写已部署且对外可达的协调器，例如 `[{"host":"stun.example.com","port":3478,"transport":"udp"}]`，重启控制面后生效。

启用自建中继后，同一 UDP 端口保留标准 STUN Binding；TURN 使用 webrtc-rs `turn 0.17.3` 的长期凭据机制、Allocate、CreatePermission、ChannelBind 和 Refresh。凭据由已批准媒体会话的设备通过 HTTPS 获取；每端短时准入、设备/账号分配配额、真实双向 UDP 限速及共同媒体租约约束见唯一接口合同 `openapi.yaml`。诊断会话不能领取中继凭据。媒体会话关闭、设备撤销或任一端续租到期都会断流。

Rust 通过已授权设备会话签发短期探测票据，UDP 监听器验票并返回映射地址。Oreach 使用 Ornova 对端到端传输进行身份认证。

## 运维与升级

配置项 `trusted_proxies`（或环境变量 `TRUSTED_PROXIES`，逗号分隔 IP）用于声明受信任的 HTTP 反向代理地址；仅当连接来源 IP 位于该列表内时，后端限频才会解析 `X-Forwarded-For` / `X-Real-IP`。该机制仅适用于 HTTP 反代转发头，不适用于 TLS 透传或 PROXY protocol。

服务停止后备份整个状态目录，包含配置、数据库及其 WAL 文件、证书和私钥。升级时保留状态目录，用新版本程序启动相同配置，数据库迁移会自动执行。每个数据库只允许一个服务进程。SIGINT / Ctrl+C 会给现有请求最多五秒退出时间。

查看 `onexus-server --help`、`onexus-setup --help` 与各子命令 `--help` 获取部署参数。构建提交、依赖与源码归档大小见发布包的 `build-info.json`。测试结果见自动化测试运行日志。

## 许可

自有代码为 AGPL-3.0-only。依赖许可与对应源码见 [LICENSES/README.md](LICENSES/README.md)。不接受外部 PR、捐赠、赞助或收购。
