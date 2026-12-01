# SPDX-License-Identifier: AGPL-3.0-only
"""公开测试密钥生成的跨语言票据夹具；只处理 JSON、HMAC 与 STUN 字节。"""
import base64
import hashlib
import hmac
import json
import struct
import zlib

KEY = bytes(range(32))
NOW = 1796126400


def b64(data):
    return base64.urlsafe_b64encode(data).decode().rstrip("=")


def claims():
    return {"v": 1, "sid": "1123456789abcdef0123456789abcdef",
            "dev": "ca2a880e5129a9206832f93908c5fee9af30dbd19085582791e907f4a5c36ea9",
            "peer": "b" * 64, "probe": "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo", "exp": NOW + 30}


def endpoint(host, port=3478):
    return {"host": host, "port": port, "transport": "udp"}


def sign(payload):
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
    mac = hmac.new(KEY, b"onexus/punch/v1\0" + raw, hashlib.sha256).digest()
    return f"p1.{b64(raw)}.{b64(mac)}"


def packet(ticket):
    username = ticket.encode()
    attrs = struct.pack("!HH", 6, len(username)) + username
    attrs += bytes(-len(attrs) % 4)
    data = struct.pack("!HHI", 1, len(attrs) + 8, 0x2112A442) + bytes(range(12)) + attrs
    return data + struct.pack("!HHI", 0x8028, 4, zlib.crc32(data) ^ 0x5354554e)


def select(configured):
    selected, ticket = [], None
    for item in configured:
        candidate = sign({**claims(), "eps": [*selected, item]})
        if len(packet(candidate)) <= 576:
            selected.append(item)
            ticket = candidate
    return selected, ticket


def vectors():
    cases = [
        ("single_dns", [endpoint("stun.example.invalid")]),
        ("two_ipv4", [endpoint("203.0.113.10"), endpoint("203.0.113.11")]),
        ("four_ipv4", [endpoint(f"203.0.113.{i}") for i in range(10, 14)]),
        ("long_first", [endpoint("a" * 48 + ".example.invalid"), endpoint("203.0.113.10")]),
        ("all_oversize", [endpoint("a" * 48 + ".example.invalid")]),
        ("empty", []),
        ("exact_576", [endpoint("a" * 39 + ".example.invalid")]),
        ("mapped_port", [endpoint("stun.example.invalid", 443)]),
    ]
    result = []
    for name, configured in cases:
        selected, ticket = select(configured)
        result.append({"name": name, "configured": configured, "endpoints": selected,
                       "ticket": ticket, "packet_hex": packet(ticket).hex() if ticket else None,
                       "packet_bytes": len(packet(ticket)) if ticket else None})
    return {"secret": b64(KEY), "now": NOW, "claims": claims(), "cases": result}


def example_grant():
    endpoints, ticket = select([endpoint("stun.example.invalid")])
    value = claims()
    return {"session_id": value["sid"], "device_id": value["dev"], "ticket": ticket,
            "expires_at": value["exp"], "udp_endpoints": endpoints, "relay_allowed": False}


def verify(spec):
    schema = spec["components"]["schemas"]["PunchGrant"]
    example = schema["examples"][0]
    assert example == example_grant(), "PunchGrant 示例必须是公开夹具生成的完整票据"
    limit = schema["properties"]["ticket"]
    assert limit["minLength"] <= len(example["ticket"]) <= limit["maxLength"]
    assert len(packet(example["ticket"])) <= 576
