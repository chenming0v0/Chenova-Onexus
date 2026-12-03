# SPDX-License-Identifier: AGPL-3.0-only
"""云端真实 CF HTTPS 签票→Rust UDP 验票；运行方法见 CF_PUNCH_UDP.md。"""
import argparse
from pathlib import Path
import secrets
import signal
import socket
import sys
import tempfile
import time

from cf_punch_checks import (
    Evidence, b64, check_grant, digest, require, tamper_device, tamper_mac, unb64,
)
from cf_punch_runtime import Runtime, metadata, probe, require_cloud


class PunchOptInRuntime(Runtime):
    def start(self, args, cwd=None):
        # 只向隔离 Worker 的真实启动命令传参，迁移和 Rust 命令保持原样。
        if args[:len(self.wrangler) + 1] == [*self.wrangler, "dev"]:
            args = [*args, "--var", "PUNCH_ENABLED:true"]
        return super().start(args, cwd)


def enroll(api, owner):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives import serialization

    key = Ed25519PrivateKey.generate()
    public = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    device_id = digest(b"ornova/device/v0\0" + public)
    identity = {"device_id": device_id, "identity_key": {"algorithm": "Ed25519", "public_key": b64(public)}}
    challenge = api.call("POST", "/v0/device_challenges", identity, owner, status=201)
    require(challenge["normalized_https_origin"] == api.origin, "challenge_origin_mismatch")
    origin, account = api.origin.encode(), challenge["account_subject"].encode()
    expected = (b"ornova/register/v0\0" + bytes.fromhex(challenge["server_instance_id"])
                + len(origin).to_bytes(2, "big") + origin + len(account).to_bytes(2, "big") + account
                + bytes.fromhex(challenge["challenge_id"]) + unb64(challenge["nonce"])
                + challenge["expires_at"].to_bytes(8, "big") + bytes.fromhex(device_id) + public)
    require(unb64(challenge["signing_input"]) == expected, "challenge_signing_input_mismatch")
    value = api.call("POST", "/v0/devices", {
        **identity, "challenge_id": challenge["challenge_id"], "proof": b64(key.sign(expected)),
        "display_name": "CF UDP 云端集成设备", "platform": "windows",
    }, owner, status=201)
    require(value["device"]["device_id"] == device_id, "registered_device_mismatch")
    return {"id": device_id, "code": value["device"]["device_code"], "pairing_password": value["pairing_password"], "token": value["device_token"]}


def create_session(api, source, target):
    session = api.call("POST", "/v0/sessions", {
        "target_device_code": target["code"], "pairing_password": target["pairing_password"], "wire_version": "ornova/0.2", "requested_grant": "diagnostic_echo",
    }, source["token"], status=201, idem=True)
    require(session["state"] == "pending", "session_not_pending")
    return session


def capabilities(api, punch_enabled=False):
    value = api.call("GET", "/v0/capabilities")
    require(value["implementation"] == "cf_edge", "issuer_is_not_cf_edge")
    if punch_enabled:
        require(value["features"]["punch"] is True, "punch_feature_not_enabled")
    else:
        require(value["features"]["punch"] is False, "punch_feature_enabled")
    require(value["features"]["relay"] is False, "relay_feature_enabled")
    require(value["stun_endpoints"] == [], "punch_leaked_into_plain_stun")
    return {"implementation": value["implementation"], "punch": value["features"]["punch"],
            "relay": False, "stun_endpoints": []}


def wait_until(runtime, deadline):
    # 使用实际时钟自然过期；等待期间持续检测子进程，不修改数据库或伪造时间。
    require(deadline - time.time() <= 32, "wait_budget_exceeded")
    while time.time() < deadline:
        runtime.alive()
        time.sleep(min(.2, max(0, deadline - time.time())))


def issue(api, session, source, peer, public):
    probe_key = b64(secrets.token_bytes(32))
    grant = api.call("POST", f"/v0/sessions/{session['session_id']}/punch_grants",
                     {"probe_public_key": probe_key}, source["token"])
    summary = check_grant(grant, session, source["id"], peer["id"], probe_key, [public], int(time.time()))
    return grant, {**summary, "http_response_sha256": api.last_hash}


def scenario(runtime, evidence, *, punch_enabled=False):
    with evidence.stage("runtime_start") as details:
        secret = b64(secrets.token_bytes(32))
        public = {"host": "127.0.0.1", "port": runtime.port(udp=True), "transport": "udp"}
        other_public = {**public, "port": runtime.port(udp=True)}
        primary = runtime.rust("primary", secret, public)
        other = runtime.rust("other", secret, other_public)
        api = runtime.cf(secret, [public], primary["config"]["tls_cert"], primary["config"]["tls_key"])
        details.update(issuer="wrangler_local_workerd", udp_endpoints=[public, other_public],
                       d1="local_migrations", https_origin=api.origin, punch_opt_in=punch_enabled)
    with evidence.stage("capabilities_before") as details:
        details.update(capabilities(api, punch_enabled))
    with evidence.stage("register_devices") as details:
        username, password = "cf_udp_" + secrets.token_hex(8), "Ci-" + secrets.token_hex(24)
        api.call("POST", "/v0/auth/register", {"username": username, "password": password}, status=201)
        owner = api.call("POST", "/v0/auth/login", {"username": username, "password": password})["access_token"]
        source, target, outsider = [enroll(api, owner) for _ in range(3)]
        api.call("PUT", f"/v0/devices/{target['id']}/lease",
                 {"accepting_sessions": True, "listen_window_seconds": 120}, target["token"])
        pending = create_session(api, source, target)
        foreign = create_session(api, outsider, target)
        details.update(device_sha256=[digest(device["id"]) for device in (source, target, outsider)])
    grant_path = f"/v0/sessions/{pending['session_id']}/punch_grants"
    request = {"probe_public_key": b64(secrets.token_bytes(32))}
    with evidence.stage("pending_rejected") as details:
        api.call("POST", grant_path, request, source["token"], status=409, code="STATE_CONFLICT")
        details.update(http_status=409, error_code="STATE_CONFLICT")
    with evidence.stage("foreign_device_rejected") as details:
        api.call("POST", grant_path, request, outsider["token"], status=404, code="NOT_FOUND")
        details.update(http_status=404, error_code="NOT_FOUND")
    with evidence.stage("foreign_session_rejected") as details:
        api.call("POST", f"/v0/sessions/{foreign['session_id']}/punch_grants",
                 request, source["token"], status=404, code="NOT_FOUND")
        details.update(http_status=404, error_code="NOT_FOUND")
    with evidence.stage("accept_session") as details:
        # 在窗口前段批准，给后续正反向 UDP 对照留足时间，且不消耗准入有效期。
        now = time.time()
        if now % 30 > 10:
            wait_until(runtime, (int(now) // 30 + 1) * 30 + .2)
        session = api.call("POST", f"/v0/sessions/{pending['session_id']}/accept",
                           {"expected_revision": pending["revision"]}, target["token"], idem=True)
        require(session["state"] == "accepted" and "admission" in session, "session_not_accepted")
        details.update(session_sha256=digest(session["session_id"]),
                       admission_expires_at=session["admission"]["expires_at"])
    with evidence.stage("cf_grant") as details:
        grant, summary = issue(api, session, source, target, public)
        details.update(summary)
    endpoint = (grant["udp_endpoints"][0]["host"], grant["udp_endpoints"][0]["port"])
    other_endpoint = (other_public["host"], other_public["port"])
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
        client.bind(("127.0.0.1", 0))
        client.settimeout(1)
        with evidence.stage("udp_valid") as details:
            runtime.alive()
            details.update(probe(client, grant["ticket"], endpoint))
        with evidence.stage("wrong_endpoint_rejected") as details:
            require(grant["expires_at"] > time.time() + 2, "endpoint_control_ticket_too_old")
            other["api"].call("GET", "/v0/health")
            details.update(probe(client, grant["ticket"], other_endpoint, accepted=False))
            other["api"].call("GET", "/v0/health")
            runtime.alive()
        with evidence.stage("tampered_mac_rejected") as details:
            require(grant["expires_at"] > time.time() + 2, "mac_control_ticket_too_old")
            altered = tamper_mac(grant["ticket"])
            details.update(probe(client, altered, endpoint, accepted=False))
            details["original_ticket_sha256"] = digest(grant["ticket"])
        with evidence.stage("tampered_device_rejected") as details:
            require(grant["expires_at"] > time.time() + 2, "device_control_ticket_too_old")
            altered = tamper_device(grant["ticket"], outsider["id"])
            details.update(probe(client, altered, endpoint, accepted=False))
            details["original_ticket_sha256"] = digest(grant["ticket"])
        with evidence.stage("same_ticket_recovery") as details:
            runtime.alive()
            details.update(probe(client, grant["ticket"], endpoint))
        with evidence.stage("expired_rejected") as details:
            wait_until(runtime, grant["expires_at"] + 1)
            require(int(time.time()) >= grant["expires_at"], "ticket_not_yet_expired")
            details.update(probe(client, grant["ticket"], endpoint, accepted=False))
            details.update(expires_at=grant["expires_at"], observed_at=int(time.time()))
        with evidence.stage("fresh_grant_recovery") as details:
            fresh, summary = issue(api, session, source, target, public)
            require(fresh["ticket"] != grant["ticket"], "expired_ticket_reissued")
            runtime.alive()
            details.update(grant=summary, udp=probe(client, fresh["ticket"], endpoint))
        with evidence.stage("other_listener_positive_control") as details:
            # 同一物理监听换成票据授权的公开身份，验证之前静默的服务能成功验票。
            runtime.advertise(other, public)
            fresh, summary = issue(api, session, target, source, public)
            details.update(grant=summary, udp=probe(client, fresh["ticket"], other_endpoint),
                           advertised_endpoint=public)
    with evidence.stage("capabilities_after") as details:
        runtime.alive()
        details.update(capabilities(api, punch_enabled))


def main():
    require_cloud()
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binaries", type=Path, required=True)
    parser.add_argument("--evidence", type=Path, required=True)
    parser.add_argument("--enable-punch", action="store_true", help="仅在本次隔离云端 Worker 显式开启真实 punch 能力")
    args = parser.parse_args()
    root = Path(__file__).resolve().parents[1]
    binaries = args.binaries.resolve()
    evidence = Evidence(args.evidence.resolve(), {})
    with evidence.stage("provenance") as details:
        provenance = metadata(root, binaries)
        evidence.value.update(provenance)
        details.update(checkout_head=provenance["checkout_head"], runtime_versions=provenance["runtime_versions"])
    with tempfile.TemporaryDirectory(prefix="onexus-cf-punch-") as temp:
        runtime_type = PunchOptInRuntime if args.enable_punch else Runtime
        runtime = runtime_type(root, binaries, temp)
        try:
            scenario(runtime, evidence, punch_enabled=args.enable_punch)
        finally:
            with evidence.stage("cleanup") as details:
                count = len(runtime.processes)
                runtime.close()
                details.update(process_groups_closed=count, remaining_processes=len(runtime.processes))
    evidence.finish()


def interrupted(_signum, _frame):
    raise KeyboardInterrupt()


if __name__ == "__main__":
    signal.signal(signal.SIGTERM, interrupted)
    try:
        main()
    except BaseException as error:
        # 不输出异常正文、局部变量、HTTP 响应或凭据；失败阶段见去敏 JSON。
        print(f"CF→UDP integration failed ({type(error).__name__}); inspect stage evidence.", file=sys.stderr)
        sys.exit(1)
