# SPDX-License-Identifier: AGPL-3.0-only
"""静态检查、本地无编译核验、云端真实协议验收及发布包组装。"""
import argparse
import ast
import json
import os
from pathlib import Path
import re
import shutil
import sqlite3
import stat
import subprocess
import sys
import tarfile
import tempfile
import tomllib
import zipfile

ROOT = Path(__file__).resolve().parents[1]


def operations():
    source = (ROOT / "server/src/api/mod.rs").read_text(encoding="utf-8")
    return set(re.findall(r'\(\s*"(GET|POST|PUT|PATCH|DELETE)",\s*"([^"]+)",\s*"([^"]+)"\s*,?\s*\)', source))


def static(spec_path):
    import yaml
    spec = yaml.safe_load(Path(spec_path).read_text(encoding="utf-8"))
    expected = {(verb.upper(), path, op["operationId"]) for path, methods in spec["paths"].items()
                for verb, op in methods.items() if verb in ("get", "post", "put", "patch", "delete")
                and "rust_server" in op["x-implementations"]}
    assert operations() == expected, "Rust 路由与超仓 OpenAPI 不一致"
    files = list((ROOT / "server").rglob("*.rs")) + list((ROOT / "tui").rglob("*.rs"))
    files += list((ROOT / "tests").glob("*.py")) + list((ROOT / "scripts").glob("*.py"))
    for path in files:
        data = path.read_bytes()
        assert b"\r" not in data and b"SPDX-License-Identifier: AGPL-3.0-only" in data, str(path)
        if path.suffix == ".py":
            ast.parse(data.decode("utf-8"))
    for path in ("Cargo.toml", "server/Cargo.toml", "tui/Cargo.toml", "rust-toolchain.toml"):
        tomllib.loads((ROOT / path).read_text(encoding="utf-8"))
    db = sqlite3.connect(":memory:")
    for migration in sorted((ROOT / "server/migrations").glob("*.sql")):
        db.executescript(migration.read_text(encoding="utf-8"))
    assert db.execute("PRAGMA user_version").fetchone()[0] == 10
    db.executescript((ROOT / "deploy/d1/schema.sql").read_text(encoding="utf-8"))
    local_source = (ROOT / "server/src/d1/local.rs").read_text(encoding="utf-8")
    for statement in re.findall(r'query\("(CREATE TABLE[^"\n]+)"\)', local_source):
        db.execute(statement)
    queries = 0
    for path in (ROOT / "server/src").rglob("*.rs"):
        for query in re.findall(r'(?:query|query_scalar)(?:::[^\n]*?)?\(\s*"([^"\n]*)"', path.read_text(encoding="utf-8")):
            db.execute("EXPLAIN " + query, [None] * query.count("?"))
            queries += 1
    db.close()
    workflow = yaml.safe_load((ROOT / ".github/workflows/rust-control2.yml").read_text(encoding="utf-8"))
    assert "branch-policy" in workflow["jobs"] and "build" in workflow["jobs"]
    from package_mode_fixture import check as check_package_mode_fixture
    package_mode_fixture = check_package_mode_fixture(
        ensure_linux_executable, verify_linux_archive_modes
    )
    print(json.dumps({"static": "passed", "operations": len(expected), "sql_statements": queries,
                      "source_files": len(files), "package_mode_fixture": package_mode_fixture}))


def runtime(binaries):
    if os.environ.get("CI") != "true":
        raise SystemExit("运行时验证仅允许在 CI 执行；本地使用 --static。")
    sys.path.insert(0, str(ROOT / "tests"))
    from harness import Harness
    import control_plane
    import security_cases
    import udp_cases
    import certificate_cases
    import shared_contract
    import grant_migration
    import lease_migration
    import punch_runtime
    grant_migration.check(ROOT, binaries)
    lease_migration.check(ROOT, binaries)
    shared_contract.check(ROOT, binaries)
    shared_contract.check(ROOT, binaries, "media_grant")
    shared_contract.check(ROOT, binaries, "media_lease")
    shared_contract.check(ROOT, binaries, "relay")
    punch_runtime.check(ROOT, binaries)
    with tempfile.TemporaryDirectory(prefix="onexus-ci-") as temp:
        harness = Harness(ROOT, binaries, temp)
        try:
            account, source, target = control_plane.check(harness)
            security_cases.check(harness, account, source, target)
            udp_cases.check(harness)
            certificate_cases.check(harness)
            report = {"result": "passed", "operations": sorted(harness.covered), "https": True,
                      "wrong_certificate_and_pin": True, "expiry": True, "owner_participant": True,
                      "shared_scenario": "tests/scenarios/shared-scenario.mjs", "purged_retries": True, "punch_udp": True,
                      "media_grant_scenario": "tests/scenarios/media-grant-scenario.mjs",
                      "media_grant_lifecycle": True, "media_lease_lifecycle": True, "lease_v3_migration": True, "grant_v2_migration": True, "idempotency_race": True, "stun_udp": True, "ca_chain_import": True, "expired_certificate_rejected": True}
            (ROOT / "dist").mkdir(exist_ok=True)
            (ROOT / "dist/verification.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8", newline="\n")
            print("HTTPS/证书/过期/越权/并发重试/UDP STUN及关闭中继HTTP合同验证通过；TURN数据面见Linux独立报告。")
        finally:
            harness.close()

def ensure_linux_executable(path):
    """在 POSIX 发布 staging 中按可读位补齐对应执行位。"""
    assert os.name == "posix", "Linux 发布包必须在 POSIX runner 上设置执行权限"
    mode = stat.S_IMODE(path.stat().st_mode)
    execute_bits = ((mode & 0o444) >> 2) | 0o100
    os.chmod(path, mode | execute_bits)
    updated = stat.S_IMODE(path.stat().st_mode)
    assert updated & 0o111, f"Linux staging 文件缺少执行权限: {path.name} mode={updated:#06o}"
    return updated


def verify_linux_archive_modes(archive_path):
    with tarfile.open(archive_path) as tar:
        members = tar.getmembers()
        modes = {}
        for binary in ("onexus-server", "onexus-setup"):
            matches = [member for member in members if Path(member.name).name == binary]
            assert len(matches) == 1, f"Linux 归档二进制成员数量异常: {binary} count={len(matches)}"
            mode = stat.S_IMODE(matches[0].mode)
            modes[binary] = mode
            assert mode & 0o111, f"Linux 归档执行权限丢失: {binary} mode={mode:#06o}"
    return modes


def package(binaries, target):
    if os.environ.get("CI") != "true":
        raise SystemExit("发布打包只在 CI 执行。")
    dist = ROOT / "dist"
    dist.mkdir(exist_ok=True)
    version = tomllib.loads((ROOT / "Cargo.toml").read_text())["workspace"]["package"]["version"]
    name = f"Chenova-Onexus-{version}-{target}"
    stage = dist / name
    stage.mkdir()
    suffix = ".exe" if "windows" in target else ""
    for binary in ("onexus-server", "onexus-setup"):
        source = Path(binaries) / (binary + suffix)
        assert source.is_file() and source.stat().st_size > 10000, "可执行文件缺失或大小异常"
        source_mode = stat.S_IMODE(source.stat().st_mode) if "linux" in target else None
        shutil.copy2(source, stage)
        if "linux" in target:
            staged_path = stage / source.name
            staged_before = stat.S_IMODE(staged_path.stat().st_mode)
            staged_mode = ensure_linux_executable(staged_path)
            print(f"Linux package mode {binary}: source={source_mode:#06o} "
                  f"staged_before={staged_before:#06o} staged={staged_mode:#06o}")
    for item in ("openapi.yaml", "webui", "LICENSE", "LICENSES", "README.md", "CHANGELOG.md", "Cargo.lock"):
        source = ROOT / item
        assert source.exists(), f"交付文件缺失: {item}"
        if source.is_dir():
            shutil.copytree(source, stage / item, ignore=shutil.ignore_patterns("node_modules", ".git", "dist"))
        else:
            shutil.copy2(source, stage / item)
    shutil.copytree(ROOT / "deploy", stage / "deploy", ignore=shutil.ignore_patterns("secrets", ".env", ".wrangler", "wrangler.jsonc"))
    assert (stage / "webui/index.html").is_file(), "管理页面尚未集成"
    metadata = json.loads(subprocess.check_output(["cargo", "metadata", "--locked", "--format-version", "1"], cwd=ROOT))
    inventory = [{key: package.get(key) for key in ("name", "version", "license", "repository", "source")} for package in metadata["packages"]]
    (stage / "LICENSES/dependencies.json").write_text(json.dumps(inventory, ensure_ascii=False, indent=2) + "\n", encoding="utf-8", newline="\n")
    with tempfile.TemporaryDirectory(prefix="onexus-source-") as temp:
        source_stage = Path(temp) / "source"
        source_stage.mkdir()
        for item in ("server", "tui", "tests", "scripts", ".github", "webui", "LICENSES"):
            shutil.copytree(ROOT / item, source_stage / item, ignore=shutil.ignore_patterns("target", "node_modules", "dist", "__pycache__", ".wrangler", ".dev.vars*", ".env*"))
        shutil.copytree(ROOT / "deploy", source_stage / "deploy", ignore=shutil.ignore_patterns("secrets", ".env", ".wrangler", "wrangler.jsonc"))
        for item in ("Cargo.toml", "Cargo.lock", "rust-toolchain.toml", "openapi.yaml", "LICENSE", "README.md", "CHANGELOG.md", ".gitignore", "Dockerfile", ".dockerignore"):
            shutil.copy2(ROOT / item, source_stage / item)
        # 独立测试库的官方源码归档按固定版本下载，只在GitHub云端打包。
        import urllib.request
        test_sources = source_stage / "test-dependencies"
        test_sources.mkdir()
        for dependency in json.loads((ROOT / "LICENSES/relay-sources.json").read_text()):
            if dependency["role"] != "cloud-test-only":
                continue
            data = urllib.request.urlopen(dependency["source"], timeout=60).read()
            if not data:
                raise ValueError("测试依赖源码下载为空")
            (test_sources / f"{dependency['name']}-{dependency['version']}.tar.gz").write_bytes(data)
        dependency_root = source_stage / "rust-dependencies"
        vendor_config = subprocess.check_output(["cargo", "vendor", "--locked", "--versioned-dirs", str(dependency_root)], cwd=ROOT, text=True)
        # cargo vendor 的绝对位置仅属于 runner，归档配置改为项目内相对位置。
        vendor_config = re.sub(r'^directory = .+$', 'directory = "rust-dependencies"', vendor_config, flags=re.MULTILINE)
        (source_stage / ".cargo").mkdir()
        (source_stage / ".cargo/config.toml").write_text(vendor_config, encoding="utf-8", newline="\n")
        for package_info in metadata["packages"]:
            if package_info["source"] is None:
                continue
            source = Path(package_info["manifest_path"]).parent
            label = f"{package_info['name']}-{package_info['version']}"
            notices = stage / "LICENSES" / label
            license_files = [p for p in source.rglob("*") if p.is_file() and (p.name.upper().startswith(("LICENSE", "LICENCE", "COPYING", "NOTICE")))]
            if package_info.get("license_file"):
                candidate = Path(package_info["license_file"])
                license_files.append(candidate if candidate.is_absolute() else source / candidate)
            for license_file in set(license_files):
                if license_file.is_file():
                    relative = license_file.relative_to(source)
                    (notices / relative).parent.mkdir(parents=True, exist_ok=True)
                    shutil.copy2(license_file, notices / relative)
        subprocess.run(["cargo", "metadata", "--offline", "--locked", "--format-version", "1"], cwd=source_stage, check=True, stdout=subprocess.DEVNULL)
        archive = dist / f"{name}-source.tar.gz"
        with tarfile.open(archive, "w:gz") as tar:
            tar.add(source_stage, arcname=f"{name}-source")
    info = {"version": version, "commit": os.environ["GITHUB_SHA"], "target": target,
            "run_url": f"https://github.com/{os.environ['GITHUB_REPOSITORY']}/actions/runs/{os.environ['GITHUB_RUN_ID']}",
            "run_attempt": int(os.environ["GITHUB_RUN_ATTEMPT"]),
            "rust": subprocess.check_output(["rustc", "--version"], text=True).strip(),
            "cargo_lock_bytes": (ROOT / "Cargo.lock").stat().st_size,
            "source_archive": archive.name, "source_archive_bytes": archive.stat().st_size,
            "linux_baseline": "Ubuntu 24.04 / glibc 2.39" if "linux" in target else None,
            "protocol_dependency": [p for p in inventory if p["name"] == "ornova"],
            "turn_dependencies": [p for p in inventory if p["name"] in ("turn", "stun", "webrtc-util", "dialoguer", "async-trait")],
            "relay_runtime_verification": "relay-verification.json" if "linux" in target else "Linux cloud artifact; Windows TURN runtime pending",
            "deployment_runtime_verification": "setup-verification.json" if "linux" in target else "Linux cloud artifact; Windows interactive TUI pending"}
    (stage / "build-info.json").write_text(json.dumps(info, ensure_ascii=False, indent=2) + "\n", encoding="utf-8", newline="\n")
    fmt = "zip" if "windows" in target else "gztar"
    if fmt == "zip":
        packed = dist / f"{name}.zip"
        # crates.io 原始源码可能保留 1970 时间戳；ZIP 将其规范化为 1980。
        with zipfile.ZipFile(packed, "w", zipfile.ZIP_DEFLATED, strict_timestamps=False) as archive_zip:
            for path in sorted(stage.rglob("*")):
                if path.is_file():
                    archive_zip.write(path, path.relative_to(dist).as_posix())
    else:
        packed = Path(shutil.make_archive(str(dist / name), fmt, root_dir=dist, base_dir=name))
    upload = dist / "release-upload"
    upload.mkdir()
    for source in (archive, packed, ROOT / "openapi.yaml"):
        shutil.copy2(source, upload / source.name)
    print("发布包、对应源码和许可证已写入 release-upload。")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--static", action="store_true")
    parser.add_argument("--spec", type=Path, default=ROOT / "openapi.yaml")
    parser.add_argument("--runtime", action="store_true")
    parser.add_argument("--package", action="store_true")
    parser.add_argument("--binaries", type=Path, default=ROOT / "target/release")
    parser.add_argument("--target")
    args = parser.parse_args()
    if args.static:
        static(args.spec)
    if args.runtime:
        runtime(args.binaries)
    if args.package:
        assert args.target, "打包需要 --target"
        package(args.binaries, args.target)


if __name__ == "__main__":
    main()
