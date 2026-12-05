# SPDX-License-Identifier: AGPL-3.0-only
"""CF→UDP 集成的纯内存校验与去敏证据；不签发任何 punch 票据。"""
import base64
from contextlib import contextmanager
import hashlib
import ipaddress
import json
import struct
import time
import zlib

COOKIE = 0x2112A442
STAGES = (
    "provenance", "runtime_start", "capabilities_before", "register_devices", "closed_rejected",
    "authorized_session", "foreign_device_rejected", "foreign_session_rejected",
    "cf_grant", "udp_valid", "wrong_endpoint_rejected", "tampered_mac_rejected",
    "tampered_device_rejected", "same_ticket_recovery", "expired_rejected",
    "fresh_grant_recovery", "other_listener_positive_control", "capabilities_after", "cleanup",
)


class CheckError(Exception):
    """只携带代码中固定的诊断标识，不携带响应正文或凭据。"""


def require(condition, code):
    if not condition:
        raise CheckError(code)


def b64(value):
    return base64.urlsafe_b64encode(value).decode("ascii").rstrip("=")


def unb64(value):
    result = base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))
    require(b64(result) == value, "noncanonical_base64url")
    return result


def digest(value):
    return hashlib.sha256(value.encode() if isinstance(value, str) else value).hexdigest()


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def packet(ticket, transaction):
    require(len(transaction) == 12, "transaction_length")
    username = ticket.encode("ascii")
    attrs = struct.pack("!HH", 0x0006, len(username)) + username
    attrs += bytes(-len(attrs) % 4)
    header = struct.pack("!HHI", 0x0001, len(attrs) + 8, COOKIE) + transaction
    message = header + attrs
    result = message + struct.pack("!HHI", 0x8028, 4, zlib.crc32(message) ^ 0x5354554E)
    require(len(result) <= 576, "stun_budget_exceeded")
    return result


def check_response(response, transaction, sender, endpoint, local):
    require(tuple(sender) == tuple(endpoint), "unexpected_udp_source")
    require(len(response) >= 20, "short_stun_response")
    kind, length, cookie = struct.unpack("!HHI", response[:8])
    require(kind == 0x0101 and cookie == COOKIE, "stun_response_header")
    require(length % 4 == 0 and length + 20 == len(response), "stun_response_length")
    require(response[8:20] == transaction, "stun_transaction_mismatch")
    mapped, offset = None, 20
    while offset < len(response):
        require(offset + 4 <= len(response), "short_stun_attribute")
        attr, size = struct.unpack("!HH", response[offset:offset + 4])
        end = offset + 4 + size
        padded = (end + 3) & ~3
        require(padded <= len(response), "truncated_stun_attribute")
        if attr == 0x0020:
            require(mapped is None and size == 8, "xor_mapped_attribute")
            value = response[offset + 4:end]
            require(value[:2] == b"\x00\x01", "xor_mapped_ipv4_family")
            port = struct.unpack("!H", value[2:4])[0] ^ (COOKIE >> 16)
            address = int.from_bytes(value[4:8], "big") ^ COOKIE
            mapped = (str(ipaddress.IPv4Address(address)), port)
        offset = padded
    require(mapped == tuple(local), "xor_mapped_address_mismatch")
    return {"source_endpoint": list(sender), "mapped_endpoint": list(mapped),
            "response_sha256": digest(response), "response_bytes": len(response)}


def check_grant(grant, session, device, peer, probe, endpoints, now):
    require(grant["session_id"] == session["session_id"], "grant_session_mismatch")
    require(grant["device_id"] == device, "grant_device_mismatch")
    require(grant["relay_allowed"] is False, "grant_relay_enabled")
    require(grant["udp_endpoints"] == endpoints, "grant_endpoints_mismatch")
    expires = grant["expires_at"]
    require(type(expires) is int and now < expires <= now + 30, "grant_lifetime")
    require(expires <= min(session["expires_at"], session["admission"]["expires_at"]),
            "grant_outlives_admission")
    parts = grant["ticket"].split(".")
    require(len(parts) == 3 and parts[0] == "p1", "ticket_format")
    raw = unb64(parts[1])
    require(len(unb64(parts[2])) == 32, "ticket_mac_length")
    payload = json.loads(raw)
    expected = {"v": 1, "sid": session["session_id"], "dev": device, "peer": peer,
                "probe": probe, "exp": expires, "eps": endpoints}
    require(payload == expected and raw == canonical(payload), "ticket_claims_mismatch")
    # 签名有效性由真实 Rust UDP 服务判断；这里没有共享密钥或签票函数。
    return {"ticket_sha256": digest(grant["ticket"]), "payload_sha256": digest(raw),
            "session_sha256": digest(session["session_id"]), "device_sha256": digest(device),
            "expires_at": expires, "udp_endpoints": endpoints, "relay_allowed": False}


def tamper_mac(ticket):
    prefix, payload, mac = ticket.split(".")
    altered = bytearray(unb64(mac))
    altered[0] ^= 1
    return ".".join((prefix, payload, b64(altered)))


def tamper_device(ticket, other_device):
    prefix, payload, mac = ticket.split(".")
    claims = json.loads(unb64(payload))
    require(claims["dev"] != other_device, "tamper_device_unchanged")
    claims["dev"] = other_device
    return ".".join((prefix, b64(canonical(claims)), mac))


class Evidence:
    def __init__(self, path, metadata):
        self.path = path
        self.value = {"schema_version": 1, "scope": "cf_https_to_rust_udp",
                      "status": "running", **metadata,
                      "stages": [{"name": name, "status": "pending"} for name in STAGES]}
        self.save()

    def save(self):
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.path.write_text(json.dumps(self.value, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    @contextmanager
    def stage(self, name):
        step = next(item for item in self.value["stages"] if item["name"] == name)
        require(step["status"] == "pending", "duplicate_evidence_stage")
        step.update(status="running", started_at=int(time.time()))
        self.save()
        details = {}
        try:
            yield details
        except BaseException as error:
            # 任意第三方异常只记录类型；固定 CheckError 代码可安全用于定位。
            step.update(status="failed", error_type=type(error).__name__)
            if isinstance(error, CheckError):
                step["check"] = str(error)
            self.value["status"] = "failed"
            raise
        else:
            step.update(status="passed", details=details)
        finally:
            step["finished_at"] = int(time.time())
            self.save()
            print(f"{name}: {step['status']}", flush=True)

    def finish(self):
        require(all(item["status"] == "passed" for item in self.value["stages"]), "incomplete_evidence")
        self.value["status"] = "passed"
        self.save()
