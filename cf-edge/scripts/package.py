# SPDX-License-Identifier: AGPL-3.0-only
"""在云端生成可部署制品及精确对应源码，不读取部署秘密。"""
import hashlib
import json
import os
import shutil
import sys
import tarfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
CF = ROOT / "cf-edge"
sys.path.insert(0, str(ROOT / "scripts"))
from archive_integrity import verify_package, verify_sums


def package():
    if os.environ.get("CI") != "true":
        raise SystemExit("发布打包只在 CI 执行。")
    dist = CF / "dist"
    stage = dist / "onexus-cf-control2"
    stage.mkdir(parents=True)
    shutil.copytree(dist / "worker", stage / "worker")
    shutil.copytree(CF / "migrations", stage / "migrations")
    shutil.copytree(ROOT / "webui", stage / "webui", ignore=shutil.ignore_patterns(".gitkeep"))
    for name in ("package.json", "package-lock.json", "wrangler.jsonc", "DEPLOYMENT.md", "NOTICE"):
        shutil.copy2(CF / name, stage / name)
    shutil.copy2(ROOT / "openapi.yaml", stage / "openapi.yaml")
    shutil.copy2(ROOT / "server/src/punch/DEPLOYMENT.md", stage / "PUNCH.md")
    shutil.copy2(ROOT / "LICENSE", stage / "LICENSE")
    shutil.copytree(ROOT / "LICENSES", stage / "LICENSES")
    config = json.loads((stage / "wrangler.jsonc").read_text(encoding="utf-8"))
    config["main"] = "worker/index.js"
    config["no_bundle"] = True
    (stage / "wrangler.jsonc").write_text(json.dumps(config, ensure_ascii=False, indent=2) + "\n", encoding="utf-8", newline="\n")
    sources = [ROOT / name for name in ("openapi.yaml", "LICENSE", "scripts/verify_openapi.py", "scripts/archive_integrity.py", ".github/workflows/cf-control2.yml")]
    for directory in (CF / "src", CF / "test", CF / "scripts", CF / "migrations", ROOT / "webui", ROOT / "LICENSES"):
        sources += [p for p in directory.rglob("*") if p.is_file() and not any(part in {"__pycache__", "generated", ".gitkeep"} for part in p.parts)]
    sources += [CF / name for name in ("package.json", "package-lock.json", "tsconfig.json", "vitest.config.ts", "wrangler.jsonc", "redocly.yaml", "DEPLOYMENT.md", "NOTICE")]
    # smoke 的 CI 适配入口也随源码保存，测试重建不缺文件。
    sources += [ROOT / "tests/shared_contract.py", ROOT / "tests/harness.py", ROOT / "tests/requirements.txt",
                ROOT / "scripts/punch_fixture.py", ROOT / "tests/fixtures/punch.json",
                ROOT / "server/src/punch/DEPLOYMENT.md"]
    for path in sources:
        assert not any(part in {".env", ".dev.vars", ".wrangler"} or part.startswith((".env.", ".dev.vars.")) for part in path.parts), "源码包含部署秘密文件"
    with tarfile.open(stage / "corresponding-source.tar.gz", "w:gz") as archive:
        for path in sorted(set(sources)):
            archive.add(path, arcname=path.relative_to(ROOT))
    info = {"version": json.loads((CF / "package.json").read_text())["version"], "commit": os.environ["GITHUB_SHA"],
            "target": "cloudflare-workers", "run_attempt": int(os.environ["GITHUB_RUN_ATTEMPT"]),
            "run_url": f"https://github.com/{os.environ['GITHUB_REPOSITORY']}/actions/runs/{os.environ['GITHUB_RUN_ID']}",
            "node": "24.22.3", "npm": "11.19.1", "production_deployed": False}
    (stage / "BUILD-INFO.json").write_text(json.dumps(info, indent=2) + "\n", encoding="utf-8", newline="\n")
    files = sorted(p for p in stage.rglob("*") if p.is_file())
    assert (stage / "worker/index.js").is_file(), "缺少 Worker 构建结果"
    (stage / "SHA256SUMS").write_text("".join(f"{hashlib.sha256(p.read_bytes()).hexdigest()}  {p.relative_to(stage).as_posix()}\n" for p in files), encoding="utf-8", newline="\n")
    verify_sums(stage)
    upload = dist / "release-upload"
    upload.mkdir()
    packed = upload / "onexus-cf-dist.tar.gz"
    with tarfile.open(packed, "w:gz") as archive:
        for path in sorted(stage.rglob("*")):
            if path.is_file():
                archive.add(path, arcname=path.relative_to(stage))
    for name in ("openapi.yaml", "corresponding-source.tar.gz"):
        shutil.copy2(stage / name, upload / name)
    verify_package(packed, same_files={name: upload / name for name in ("openapi.yaml", "corresponding-source.tar.gz")})
    (upload / "SHA256SUMS").write_text("".join(f"{hashlib.sha256(p.read_bytes()).hexdigest()}  {p.name}\n" for p in sorted(upload.iterdir())), encoding="utf-8", newline="\n")
    verify_sums(upload)
    print(f"已核对完整 CF 包 {len(files)} 个文件、独立 OpenAPI/源码同字节与发布 SHA256SUMS。")


if __name__ == "__main__":
    package()
