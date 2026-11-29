#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""把 D1 / KV 的真实 ID 写回 wrangler.jsonc，保留注释与格式。"""

import argparse
import json
import re
import sys
from pathlib import Path


def replace_value(pattern: str, replacement: str, text: str) -> tuple[str, bool]:
    """替换正则第 2 组（旧值），保留前后缀。"""
    match = re.search(pattern, text, re.DOTALL)
    if not match:
        return text, False
    start, end = match.span(2)
    return text[:start] + replacement + text[end:], True


def patch(text: str, db_id: str, kv_id: str, domain: str | None) -> str:
    text, db_ok = replace_value(
        r'("database_id"\s*:\s*")([^"]*)(")', db_id, text
    )
    if not db_ok:
        raise SystemExit("wrangler.jsonc 缺少 database_id 字段")

    kv_match = re.search(r'"kv_namespaces"\s*:\s*\[(.*?)\]', text, re.DOTALL)
    if not kv_match:
        raise SystemExit("wrangler.jsonc 缺少 kv_namespaces 配置")
    block = kv_match.group(1)
    new_block, kv_ok = replace_value(r'("id"\s*:\s*")([^"]*)(")', kv_id, block)
    if not kv_ok:
        raise SystemExit("wrangler.jsonc 的 kv_namespaces 缺少 id 字段")
    text = text[: kv_match.start(1)] + new_block + text[kv_match.end(1) :]

    if domain:
        routes_json = json.dumps(
            [{"pattern": domain, "custom_domain": True}], ensure_ascii=False
        )
        if re.search(r'"routes"\s*:', text):
            text = re.sub(
                r'"routes"\s*:\s*\[.*?\]',
                f'"routes": {routes_json}',
                text,
                count=1,
                flags=re.DOTALL,
            )
        else:
            route_line = f'  "routes": {routes_json},\n'
            name_match = re.search(r'^\s*"name"\s*:\s*"[^"]*",\s*$', text, re.MULTILINE)
            if not name_match:
                raise SystemExit("wrangler.jsonc 缺少 name 字段，无法插入 routes")
            text = text[: name_match.end()] + "\n" + route_line.rstrip("\n") + text[name_match.end() :]

    return text


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--db", required=True, help="D1 database id")
    parser.add_argument("--kv", required=True, help="KV namespace id")
    parser.add_argument("--domain", default=None, help="可选自定义域名")
    parser.add_argument(
        "--file",
        default=str(Path(__file__).resolve().parent.parent / "wrangler.jsonc"),
    )
    args = parser.parse_args()

    path = Path(args.file)
    original = path.read_text(encoding="utf-8")
    updated = patch(original, args.db, args.kv, args.domain)
    if updated != original:
        path.write_text(updated, encoding="utf-8")
        print(f"已更新 {path}")
    else:
        print("配置无需修改")
    return 0


if __name__ == "__main__":
    sys.exit(main())
