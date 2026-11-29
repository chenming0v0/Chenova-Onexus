# SPDX-License-Identifier: AGPL-3.0-only
"""在云端生成可部署制品及精确对应源码，不读取部署秘密。"""
import hashlib
import json
import os
import shutil
import tarfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
CF = ROOT / "cf-edge"
DIST = CF / "dist"
PACKAGE = DIST / "onexus-cf-control2"
PACKAGE.mkdir(parents=True, exist_ok=True)
shutil.copytree(DIST / "worker", PACKAGE / "worker", dirs_exist_ok=True)
for source in ("migrations",):
    shutil.copytree(CF / source, PACKAGE / source, dirs_exist_ok=True)
shutil.copytree(ROOT / "webui", PACKAGE / "webui", dirs_exist_ok=True)
for name in ("package.json", "package-lock.json", "wrangler.jsonc", "DEPLOYMENT.md", "NOTICE"):
    shutil.copy2(CF / name, PACKAGE / name)
shutil.copy2(ROOT / "openapi.yaml", PACKAGE / "openapi.yaml")
shutil.copy2(ROOT / "LICENSE", PACKAGE / "LICENSE")
# 分发配置指向已经构建的模块，保留零资源 ID 作为显式待填项。
config = json.loads((PACKAGE / "wrangler.jsonc").read_text(encoding="utf-8"))
config["main"] = "worker/index.js"
config["no_bundle"] = True
(PACKAGE / "wrangler.jsonc").write_text(json.dumps(config, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
sources = [ROOT / "openapi.yaml", ROOT / "LICENSE", ROOT / "scripts/verify_openapi.py", ROOT / ".github/workflows/cf-control2.yml"]
for directory in (CF / "src", CF / "test", CF / "scripts", CF / "migrations", ROOT / "webui"):
    sources += [p for p in directory.rglob("*") if p.is_file() and "__pycache__" not in p.parts and "generated" not in p.parts]
sources += [CF / name for name in ("package.json", "package-lock.json", "tsconfig.json", "vitest.config.ts", "wrangler.jsonc", "redocly.yaml", "DEPLOYMENT.md", "NOTICE")]
with tarfile.open(PACKAGE / "corresponding-source.tar.gz", "w:gz") as archive:
    for path in sorted(sources):
        archive.add(path, arcname=path.relative_to(ROOT))
info = {"version": "0.1.0-control2.1", "commit": os.environ["GITHUB_SHA"],
        "run_url": f"https://github.com/{os.environ['GITHUB_REPOSITORY']}/actions/runs/{os.environ['GITHUB_RUN_ID']}",
        "node": "24.22.3", "npm": "11.19.1", "production_deployed": False}
(PACKAGE / "BUILD-INFO.json").write_text(json.dumps(info, indent=2) + "\n", encoding="utf-8")
files = sorted(p for p in PACKAGE.rglob("*") if p.is_file() and p.name != "SHA256SUMS")
assert (PACKAGE / "worker/index.js").is_file(), "缺少 Worker 构建结果"
(PACKAGE / "SHA256SUMS").write_text("".join(f"{hashlib.sha256(p.read_bytes()).hexdigest()}  {p.relative_to(PACKAGE).as_posix()}\n" for p in files), encoding="utf-8")
print(f"已打包 {len(files)} 个文件。")
