# SPDX-License-Identifier: AGPL-3.0-only
"""把唯一的 openapi.yaml 同步到本仓根目录。

正式文件只在超仓 MoFo-Remote 的根目录维护一份，本仓不跟踪它（见 .gitignore），构建前同步使用。
来源优先级：环境变量 OPENAPI_SOURCE（本地路径或 http(s) 地址）→ 同一工作区里的超仓（../openapi.yaml）
→ 超仓分支上的原始文件（OPENAPI_SOURCE_REPO、OPENAPI_SOURCE_REF 可覆盖）。
"""
from __future__ import annotations

import os
import pathlib
import re
import sys
import urllib.error
import urllib.request

ROOT = pathlib.Path(__file__).resolve().parents[1]
TARGET = ROOT / "openapi.yaml"
SUPER_REPO = os.environ.get("OPENAPI_SOURCE_REPO", "chenming0v0/MoFo-Remote")
SUPER_REF = os.environ.get("OPENAPI_SOURCE_REF", "4467cd31c92fbeacf2b73f985110dbeff08c6ee7")


def locate() -> tuple[str, str]:
    source = os.environ.get("OPENAPI_SOURCE", "").strip()
    if source:
        return ("url" if source.startswith(("http://", "https://")) else "path", source)
    sibling = ROOT.parent / "openapi.yaml"
    if (ROOT.parent / ".gitmodules").is_file() and sibling.is_file():
        return ("path", str(sibling))
    return ("url", f"https://raw.githubusercontent.com/{SUPER_REPO}/{SUPER_REF}/openapi.yaml")


def read(kind: str, source: str) -> bytes:
    if kind == "path":
        return pathlib.Path(source).read_bytes()
    try:
        with urllib.request.urlopen(source, timeout=30) as response:
            return response.read()
    except (OSError, urllib.error.URLError) as exc:
        raise SystemExit(f"取不到超仓的 openapi.yaml：{source}（{exc}）。先确认超仓 {SUPER_REF} 分支根目录已有该文件。")


def main() -> int:
    kind, source = locate()
    data = read(kind, source)
    if not re.search(rb"(?m)^openapi:\s*\S+", data[:4096]):
        raise SystemExit(f"来源不是 OpenAPI 文档：{source}")
    if TARGET.is_file() and TARGET.read_bytes() == data:
        print(f"openapi.yaml 已与超仓一致（来源：{source}）")
        return 0
    TARGET.write_bytes(data)
    print(f"openapi.yaml 已从超仓同步（来源：{source}）")
    return 0


if __name__ == "__main__":
    sys.exit(main())
