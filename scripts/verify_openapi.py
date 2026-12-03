# SPDX-License-Identifier: AGPL-3.0-only
"""检查唯一契约、路由、运行时投影及静态管理页的同步状态。"""
import argparse
import json
import re
from pathlib import Path
import yaml
from punch_fixture import verify as verify_punch_fixture, vectors as punch_vectors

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

def verify_grants(spec):
    schemas = spec["components"]["schemas"]
    assert schemas["SessionGrant"]["enum"] == ["diagnostic_echo", "media_session"]
    grant_ref = "#/components/schemas/SessionGrant"
    for name in ("SessionCreateRequest", "Session", "MailboxEvent"):
        schema = schemas[name]
        assert "requested_grant" in schema["required"], name
        assert schema["properties"]["requested_grant"]["$ref"] == grant_ref, name
        assert schema["additionalProperties"] is False, name
    accept = schemas["SessionAcceptRequest"]
    assert accept["required"] == ["expected_revision"]
    assert accept["properties"]["expected_grant"]["$ref"] == grant_ref
    assert accept["properties"]["expected_grant"]["default"] == "diagnostic_echo"
    assert accept["additionalProperties"] is False
    for name in ("SessionDecisionRequest", "CloseSessionRequest", "PublishCandidatesRequest"):
        assert "requested_grant" not in schemas[name]["properties"]
        assert "expected_grant" not in schemas[name]["properties"]
        assert schemas[name]["additionalProperties"] is False
    for action, name in (("accept", "SessionAcceptRequest"), ("reject", "SessionDecisionRequest")):
        operation = spec["paths"][f"/v0/sessions/{{session_id}}/{action}"]["post"]
        assert operation["requestBody"]["content"]["application/json"]["schema"]["$ref"] == f"#/components/schemas/{name}"
    for name in ("SessionCreateRequest", "Session"):
        assert {item["requested_grant"] for item in schemas[name]["examples"]} == {"diagnostic_echo", "media_session"}
    assert schemas["WireVersion"]["enum"] == ["ornova/0.2"]



def verify_media_lease(spec):
    schemas = spec["components"]["schemas"]
    request = schemas["SessionLeaseRequest"]
    assert request["required"] == ["expected_grant", "lease_generation"]
    assert request["properties"]["expected_grant"]["const"] == "media_session"
    assert request["additionalProperties"] is False
    assert schemas["MediaSessionLease"]["additionalProperties"] is False
    assert schemas["Session"]["properties"]["media_lease"]["$ref"] == "#/components/schemas/MediaSessionLease"
    assert "session_lease_renewed" in schemas["MailboxEvent"]["properties"]["event_type"]["enum"]
    for name, seconds in (("media_lease_ttl_seconds", 120), ("media_lease_renew_after_seconds", 30), ("media_session_max_seconds", 28800)):
        assert schemas["Limits"]["properties"][name]["const"] == seconds
    path = spec["paths"]["/v0/sessions/{session_id}/lease"]
    for method in ("put", "delete"):
        assert path[method]["security"] == [{"device_bearer": []}]
        assert path[method]["parameters"] == [{"$ref": "#/components/parameters/SessionId"}]
    assert "requestBody" not in path["delete"]
    assert path["put"]["requestBody"]["content"]["application/json"]["schema"]["$ref"] == "#/components/schemas/SessionLeaseRequest"


def verify_relay(spec):
    schemas = spec["components"]["schemas"]
    assert schemas["Limits"]["properties"]["relay_allocation_ttl_seconds"]["const"] == 60
    assert schemas["RelayConfiguration"]["properties"]["allocation_lifetime_seconds"]["const"] == 600
    assert schemas["RelayRegistry"]["properties"]["verification"]["const"] == "unverified"
    assert schemas["RelayCredentialRequest"]["properties"]["expected_grant"]["const"] == "media_session"
    assert schemas["RelayCredentials"]["properties"]["requested_grant"]["const"] == "media_session"
    assert schemas["RelayCredentials"]["properties"]["password"]["$ref"] == "#/components/schemas/Nonce"
    assert schemas["Candidate"]["properties"]["kind"]["enum"] == ["host", "srflx", "relay"]
    relay = schemas["RelayConfiguration"]
    assert {"max_peer_udp_payload", "dont_fragment"} <= set(relay["required"])
    assert relay["properties"]["max_peer_udp_payload"]["const"] == 1452
    assert relay["properties"]["dont_fragment"]["type"] == "boolean"
    turn = spec["x-turn-policy"]
    assert turn["max_payload_bytes"] == 1452
    assert turn["max_channel_udp_payload_bytes"] == 1456
    assert turn["max_send_indication_udp_payload_bytes"] == 1496
    assert turn["max_data_indication_udp_payload_bytes"] == 1488
    assert turn["dont_fragment"] is True
    for method in ("put", "delete"):
        operation = spec["paths"]["/v0/sessions/{session_id}/relay"][method]
        assert operation["security"] == [{"device_bearer": []}]
        assert "422" in operation["responses"]


def verify_punch(spec):
    schemas = spec["components"]["schemas"]
    assert schemas["Limits"]["properties"]["punch_ticket_ttl_seconds"]["const"] == 30
    grant = schemas["PunchGrant"]
    assert grant["additionalProperties"] is False
    assert grant["properties"]["relay_allowed"]["const"] is False
    assert grant["properties"]["udp_endpoints"]["minItems"] == 1
    assert grant["properties"]["udp_endpoints"]["maxItems"] == 4
    request = schemas["PunchGrantRequest"]
    assert request["required"] == ["probe_public_key"]
    assert set(request["properties"]) == {"probe_public_key"}
    assert request["additionalProperties"] is False
    operation = spec["paths"]["/v0/sessions/{session_id}/punch_grants"]["post"]
    assert operation["security"] == [{"device_bearer": []}]
    assert operation["x-capability"] == "punch"
    assert operation["x-implementation-status"] == "implemented"
    assert "503" in operation["responses"]
    assert operation["requestBody"]["content"]["application/json"]["schema"]["$ref"] == "#/components/schemas/PunchGrantRequest"


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--sync", action="store_true", help="同步由正式契约派生的文件")
    args = parser.parse_args()
    spec = yaml.load((ROOT / "openapi.yaml").read_text(encoding="utf-8"), Loader=UniqueLoader)
    assert spec["openapi"] == "3.1.0"
    verify_grants(spec)
    verify_media_lease(spec)
    verify_relay(spec)
    verify_punch(spec)
    verify_punch_fixture(spec)
    operations = {}
    for path, methods in spec["paths"].items():
        assert path.startswith("/v0/")
        assert not any(part in path for part in ("/password", "/admin/", "/relay_allocations"))
        for method, op in methods.items():
            assert op["x-implementation-status"] == "implemented"
            assert op["operationId"] not in operations
            assert "security" in op and "responses" in op
            operations[op["operationId"]] = {"method": method.upper(), "path": path}
    assert len(spec["paths"]) == 27 and len(operations) == 33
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
    derived[ROOT / "cf-edge/src/openapi.ts"] = (
        "// SPDX-License-Identifier: AGPL-3.0-only\n// CI 从唯一正式契约生成；勿手动编辑。\n"
        + "export const openapiYaml=" + json.dumps((ROOT / "openapi.yaml").read_text(encoding="utf-8"), ensure_ascii=False) + ";\n"
    )
    derived[ROOT / "tests/fixtures/punch.json"] = json.dumps(punch_vectors(), ensure_ascii=False, indent=2) + "\n"
    for path, content in derived.items():
        if args.sync:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(content, encoding="utf-8", newline="\n")
        else:
            assert path.read_text(encoding="utf-8") == content, f"契约投影未同步: {path}"
    for path in [ROOT / "openapi.yaml", *derived]:
        assert b"\r" not in path.read_bytes(), f"行尾必须为 LF: {path}"
    js = (ROOT / "webui/app.js").read_text(encoding="utf-8")
    assert not any(x in js for x in ("innerHTML", "localStorage", "sessionStorage"))
    print(f"OpenAPI 静态检查通过：{len(spec['paths'])} 路径 / {len(operations)} 操作，引用、路由、派生文件和 Web UI 同步。")

if __name__ == "__main__":
    main()
