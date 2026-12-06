# 已废弃的 CF 独立方案遗留（2026-12-06 归档）

CF 独立方案已废弃，后续只走「CF 数据 + Rust 后端」或纯 Rust 后端。
本目录归档废弃时 dev 上未提交的 CF 相关内容，均原样保存，不参与任何构建：

- `cf-edge/`：dev 工作区里的 `cf-edge/` 未跟踪文件（不含 `node_modules/` 与 `test-results/`）
- `tests/`：`tests/CF_PUNCH_UDP.md`、`tests/cf_punch_runtime.py`
- `workflows/`：新增的三个工作流 `cf-control.yml`、`cf-punch-udp-control.yml`、
  `official-smoke-control.yml`，以及带 `cf` job 的 `password-policy.yml`
  （存为 `password-policy.with-cf-job.yml`）

工作流只作留档，放在本目录下不会被 GitHub 当作工作流运行。
