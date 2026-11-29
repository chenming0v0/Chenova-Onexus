# SPDX-License-Identifier: AGPL-3.0-only
"""检查唯一契约、路由、运行时投影及静态管理页的同步状态。"""
import argparse
import json
import re
from pathlib import Path
import yaml

ROOT = Path(__file__).resolve().parents[1]
class UniqueLoader(yaml.SafeLoader):
    pass

def mapping(loader, node, deep=False):
    result = {}
    for key_node, value_node in node.value:
        key = loader.construct_object(key_node, deep=deep)
        if key in result:
            raise ValueError(f"重复 YAML 键: {key}")
        result[key] = loader.construct_object(value_node, deep=deep)
    return result
UniqueLoader.add_constructor(yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, mapping)

def strip(value):
    if isinstance(value, dict):
        return {k: strip(v) for k, v in value.items() if k not in ("example", "examples", "description", "summary")}
    if isinstance(value, list):
        return [strip(v) for v in value]
    return value

def walk(value):
    yield value
    if isinstance(value, dict):
        for v in value.values():
            yield from walk(v)
    elif isinstance(value, list):
        for v in value:
            yield from walk(v)

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--sync", action="store_true", help="同步由正式契约派生的文件")
    args = parser.parse_args()
    spec = yaml.load((ROOT / "openapi.yaml").read_text(encoding="utf-8"), Loader=UniqueLoader)
    assert spec["openapi"] == "3.1.0"
    operations = {}
    for path, methods in spec["paths"].items():
        assert path.startswith("/v0/")
        assert not any(part in path for part in ("/password", "/admin/", "/punch_grants", "/relay_allocations"))
        for method, op in methods.items():
            assert op["x-implementation-status"] == "implemented"
            assert op["operationId"] not in operations
            assert "security" in op and "responses" in op
            operations[op["operationId"]] = {"method": method.upper(), "path": path}
    assert len(operations) == 21
    for value in walk(spec):
        if not isinstance(value, dict):
            continue
        if "$ref" in value:
            target = spec
            for part in value["$ref"].removeprefix("#/").split("/"):
                target = target[part]
        for name in value.get("properties", {}):
            assert re.fullmatch(r"[a-z][a-z0-9_]*", name), name
            assert name not in ("private_key", "session_key")
    router = (ROOT / "cf-edge/src/router.ts").read_text(encoding="utf-8")
    routes = {op: {"method": method, "path": path} for method, path, op in re.findall(
        r'method:"([A-Z]+)",path:"([^"]+)",operationId:"([^"]+)"', router)}
    assert routes == operations, "路由与 OpenAPI 不一致"
    projection = json.dumps(strip(spec), ensure_ascii=False, indent=2) + "\n"
    ui_ops = "// SPDX-License-Identifier: AGPL-3.0-only\n// 从 openapi.yaml 生成；用 verify_openapi.py --sync 更新。\nexport const operations = " + json.dumps(operations, ensure_ascii=False, indent=2) + ";\n"
    derived = {ROOT / "cf-edge/src/contract.json": projection, ROOT / "webui/operations.js": ui_ops,
               ROOT / "webui/openapi.yaml": (ROOT / "openapi.yaml").read_text(encoding="utf-8")}
    for path, content in derived.items():
        if args.sync:
            path.write_text(content, encoding="utf-8", newline="\n")
        else:
            assert path.read_text(encoding="utf-8") == content, f"契约投影未同步: {path}"
    for path in [ROOT / "openapi.yaml", *derived]:
        assert b"\r" not in path.read_bytes(), f"行尾必须为 LF: {path}"
    js = (ROOT / "webui/app.js").read_text(encoding="utf-8")
    assert not any(x in js for x in ("innerHTML", "localStorage", "sessionStorage"))
    print("OpenAPI 静态检查通过：17 路径 / 21 操作，引用、路由、派生文件和 Web UI 同步。")

if __name__ == "__main__":
    main()
