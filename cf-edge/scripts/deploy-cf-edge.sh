#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# cf-edge 一键部署：幂等创建 D1/KV、写回 wrangler.jsonc、执行 schema、
# 配置 TICKET_SECRET、部署并做 /healthz 冒烟。
#
# 用法：
#   ./scripts/deploy-cf-edge.sh --dry-run
#   CLOUDFLARE_API_TOKEN=... CLOUDFLARE_ACCOUNT_ID=... TICKET_SECRET=... \
#     ./scripts/deploy-cf-edge.sh --location apac [--domain signal.example.com]

set -euo pipefail

DRY_RUN=0
LOCATION="apac"
DOMAIN=""

while [[ $# -gt 0 ]]; do
  case "$1" in
    --dry-run) DRY_RUN=1; shift ;;
    --yes) shift ;;
    --location) LOCATION="${2:?--location 缺少参数}"; shift 2 ;;
    --domain) DOMAIN="${2:?--domain 缺少参数}"; shift 2 ;;
    -h|--help)
      sed -n '2,20p' "$0"
      exit 0
      ;;
    *) echo "未知参数: $1" >&2; exit 2 ;;
  esac
done

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

if [[ ! -d node_modules ]]; then
  npm ci
fi

if [[ "$DRY_RUN" == "1" ]]; then
  echo "== cf-edge dry-run =="
  npx tsc --noEmit
  npx vitest run
  npx wrangler deploy --dry-run --outdir=dist-check
  echo "DRY-RUN OK"
  exit 0
fi

: "${CLOUDFLARE_API_TOKEN:?缺少 CLOUDFLARE_API_TOKEN}"
: "${CLOUDFLARE_ACCOUNT_ID:?缺少 CLOUDFLARE_ACCOUNT_ID}"
: "${TICKET_SECRET:?缺少 TICKET_SECRET}"
if (( ${#TICKET_SECRET} < 32 )); then
  echo "TICKET_SECRET 至少需要 32 个字符" >&2
  exit 1
fi

export CLOUDFLARE_API_TOKEN CLOUDFLARE_ACCOUNT_ID

echo "== 检查 Cloudflare 登录状态 =="
npx wrangler whoami >/dev/null

find_d1_id() {
  npx wrangler d1 list --json 2>/dev/null | node -e '
let s = "";
process.stdin.on("data", (d) => (s += d));
process.stdin.on("end", () => {
  try {
    const arr = JSON.parse(s);
    const list = Array.isArray(arr) ? arr : arr.result || arr.databases || [];
    const item = list.find((v) => v.name === "mofo");
    if (item) process.stdout.write(item.uuid || item.database_id || "");
  } catch (error) {
    process.exit(4);
  }
});
'
}

find_kv_id() {
  npx wrangler kv namespace list 2>/dev/null | node -e '
let s = "";
process.stdin.on("data", (d) => (s += d));
process.stdin.on("end", () => {
  try {
    const arr = JSON.parse(s);
    const list = Array.isArray(arr) ? arr : arr.result || arr.namespaces || [];
    const item = list.find((v) => v.title === "mofo-kv" || v.name === "mofo-kv");
    if (item) process.stdout.write(item.id || "");
  } catch (error) {
    process.exit(4);
  }
});
'
}

echo "== 准备 D1 数据库 =="
DB_ID="$(find_d1_id)"
if [[ -z "$DB_ID" ]]; then
  npx wrangler d1 create mofo --location "$LOCATION"
  DB_ID="$(find_d1_id)"
fi
[[ -n "$DB_ID" ]] || { echo "无法获取 D1 database id" >&2; exit 1; }
echo "D1: $DB_ID"

echo "== 准备 KV namespace =="
KV_ID="$(find_kv_id)"
if [[ -z "$KV_ID" ]]; then
  npx wrangler kv namespace create mofo-kv
  KV_ID="$(find_kv_id)"
fi
[[ -n "$KV_ID" ]] || { echo "无法获取 KV namespace id" >&2; exit 1; }
echo "KV: $KV_ID"

echo "== 写回 wrangler.jsonc =="
if [[ -n "$DOMAIN" ]]; then
  python3 scripts/patch-wrangler-ids.py --db "$DB_ID" --kv "$KV_ID" --domain "$DOMAIN"
else
  python3 scripts/patch-wrangler-ids.py --db "$DB_ID" --kv "$KV_ID"
fi

echo "== 初始化 D1 schema =="
npx wrangler d1 execute mofo --remote --file=schema.sql --yes

echo "== 配置 TICKET_SECRET =="
printf '%s' "$TICKET_SECRET" | npx wrangler secret put TICKET_SECRET

echo "== 部署 Worker =="
npx wrangler deploy 2>&1 | tee deploy.log

URL=""
if [[ -n "$DOMAIN" ]]; then
  URL="https://$DOMAIN"
else
  URL="$(sed -r 's/\x1B\[[0-9;]*[mK]//g' deploy.log \
    | grep -oE 'https://[A-Za-z0-9._-]+\.workers\.dev' \
    | head -1 || true)"
fi
[[ -n "$URL" ]] || { echo "部署成功但未能从日志解析 URL" >&2; exit 1; }

echo "== 健康检查: $URL/healthz =="
for _ in $(seq 1 20); do
  if curl -fsS "$URL/healthz" >/dev/null; then
    HEALTH="OK"
    break
  fi
  sleep 3
done
[[ "${HEALTH:-}" == "OK" ]] || { echo "健康检查失败: $URL/healthz" >&2; exit 1; }

cat > deploy-summary.md <<EOF
## cf-edge 部署完成

- Worker：mofo-signal
- 地址：$URL
- 健康检查：$URL/healthz → OK
- D1：$DB_ID
- KV：$KV_ID

客户端「服务器」里添加该地址即可登录/使用公益后端。
EOF
cat deploy-summary.md
