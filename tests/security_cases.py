# SPDX-License-Identifier: AGPL-3.0-only
"""证书、有效期、权限和事务竞争的真实网络验证。"""
from concurrent.futures import ThreadPoolExecutor
import hashlib
import http.client
import json
import os
from pathlib import Path
import socket
import ssl
import time
import uuid
from harness import b64, unb64


def check(h, account, source, target):
    h.clear_rates()
    for context, pin in [(ssl.create_default_context(), None), (h.context, "0" * 64)]:
        try:
            h.request("GET", "/v0/health", context=context, pin=pin)
        except ssl.SSLError:
            pass
        else:
            raise AssertionError("错误证书/指纹未被拒绝")
    plain = http.client.HTTPConnection("127.0.0.1", h.port, timeout=2)
    try:
        plain.request("GET", "/v0/health")
        response = plain.getresponse()
        assert response.status != 200, "TLS 端口意外接受明文 HTTP"
    except (OSError, http.client.HTTPException):
        pass
    finally:
        plain.close()
    h.request("POST", "/v0/auth/login", raw=b'{"username":"account_a","username":"account_b","password":"wrong-password-123"}', headers={"Content-Type": "application/json"}, status=400)
    h.request("POST", "/v0/auth/login", {"username": "account_a", "password": h.password, "private_key": "forbidden"}, status=400)
    h.request("POST", "/v0/auth/login", raw=b"x" * 16385, headers={"Content-Type": "application/json"}, status=413)
    h.request("POST", "/v0/auth/login", raw=b"{}", headers={"Content-Type": "text/plain"}, status=415)
    h.request("POST", "/v0/auth/login", raw=b"{}", headers={"Content-Type": "application/json", "Content-Encoding": "gzip"}, status=415)
    h.request("GET", "/v0/health", headers={"Origin": "https://untrusted.invalid"}, status=403)
    h.request("POST", "/v0/auth/password", {}, account, status=404)
    h.request("GET", "/v0/admin/status", token=account, status=404)
    key, request = h.identity()
    challenge = h.request("POST", "/v0/device_challenges", request, account, status=201)
    body = {**request, "challenge_id": challenge["challenge_id"], "proof": b64(key.sign(unb64(challenge["signing_input"]))), "display_name": "签名测试", "platform": "android"}
    bad = {**body, "proof": b64(bytes(64))}
    h.request("POST", "/v0/devices", bad, account, status=403)
    h.fixture("UPDATE challenges SET expires_at=? WHERE challenge_id=?", (int(time.time()) - 1, challenge["challenge_id"]))
    h.request("POST", "/v0/devices", body, account, status=410, code="CHALLENGE_EXPIRED")
    h.clear_rates()
    h.lease(source, False)
    h.lease(target)
    session = h.session(source, target)
    sid = session["session_id"]
    h.fixture("UPDATE sessions SET expires_at=? WHERE session_id=?", (int(time.time()) - 1, sid))
    h.request("POST", f"/v0/sessions/{sid}/accept", {"expected_revision": 1}, target["token"], status=410, code="SESSION_EXPIRED", idem=uuid.uuid4().hex)
    expired = h.request("GET", f"/v0/sessions/{sid}", token=source["token"])
    assert expired["state"] == "expired" and "admission" not in expired
    session = h.session(source, target)
    sid = session["session_id"]
    idem = uuid.uuid4().hex
    h.request("POST", f"/v0/sessions/{sid}/accept", {"expected_revision": 1}, target["token"], idem=idem)
    h.fixture("UPDATE sessions SET admission_expires_at=? WHERE session_id=?", (int(time.time()) - 1, sid))
    result = h.request("POST", f"/v0/sessions/{sid}/accept", {"expected_revision": 1}, target["token"], idem=idem)
    assert "admission" not in result, "幂等重试泄露过期准入秘密"
    h.clear_rates()
    h.request("PUT", f"/v0/sessions/{sid}/candidates", {"candidate_generation": 1, "transport_identity": h.transport_identity(source), "candidates": [{"kind": "host", "transport": "udp", "address": "https://invalid.example", "port": 90, "expires_at": int(time.time()) + 20}]}, source["token"], status=400)
    h.clear_rates()
    h.request("PUT", f"/v0/sessions/{sid}/candidates", {"candidate_generation": 1, "transport_identity": h.transport_identity(source), "candidates": [{"kind": "host", "transport": "udp", "address": "127.0.0.1", "port": 90, "expires_at": int(time.time()) + 5}]}, source["token"])
    time.sleep(5.1)
    result = h.request("GET", f"/v0/sessions/{sid}", token=target["token"])
    assert not result["candidate_sets"][0]["candidates"], "候选到期后仍出现在响应中"
    h.clear_rates()
    mailbox = h.request("GET", "/v0/mailbox", token=source["token"])
    h.fixture("UPDATE devices SET mailbox_floor=999999 WHERE device_id=?", (source["id"],))
    h.clear_rates()
    h.request("GET", "/v0/mailbox?cursor=" + mailbox["next_cursor"], token=source["token"], status=410, code="CURSOR_EXPIRED")
    h.fixture("UPDATE devices SET mailbox_floor=0,polling_until=? WHERE device_id=?", (int(time.time()) - 1, source["id"]))
    h.clear_rates()
    h.request("GET", "/v0/mailbox", token=source["token"], status=410, code="POLL_WINDOW_CLOSED")
    h.clear_rates()
    session = h.session(source, target)
    sid = session["session_id"]
    same_key = uuid.uuid4().hex
    with ThreadPoolExecutor(max_workers=2) as executor:
        futures = [executor.submit(h.request, "POST", f"/v0/sessions/{sid}/accept", {"expected_revision": 1}, target["token"], idem=same_key) for _ in range(2)]
        values = [future.result() for future in futures]
    assert values[0]["admission"] == values[1]["admission"] and values[0]["revision"] == 2
    assert h.fixture("SELECT count(*) FROM events WHERE session_id=? AND event_type='session_accepted'", (sid,))[0][0] == 2
    token_hash = hashlib.sha256(source["token"].encode()).hexdigest()
    assert h.fixture("SELECT count(*) FROM tokens WHERE hash=?", (token_hash,))[0][0] == 1
    h.fixture("UPDATE tokens SET expires_at=? WHERE hash=?", (int(time.time()) - 1, token_hash))
    h.request("GET", "/v0/devices", token=source["token"], status=401)
    fingerprint = h.pin
    h.stop()
    h.start()
    assert hashlib.sha256(ssl.PEM_cert_to_DER_cert(h.cert.read_text())).hexdigest() == fingerprint
    h.request("GET", "/v0/account", token=account)
    h.command(h.setup, "init", "--no-relay", "--data-dir", h.data, "--url", h.origin, success=False)
    assert hashlib.sha256(ssl.PEM_cert_to_DER_cert(h.cert.read_text())).hexdigest() == fingerprint
    if os.name != "nt":
        assert (h.data.stat().st_mode & 0o077) == 0
        assert ((h.data / "tls-key.pem").stat().st_mode & 0o077) == 0
    h.command(h.setup, "init", "--no-relay", "--data-dir", h.temp / "wrong-name", "--url", "https://wrong-name.example:8443",
              "--tls-cert", h.cert, "--tls-key", h.data / "tls-key.pem", success=False)
    # 使用部署 CLI 导入已有证书，输出只含 URL/指纹与文件位置。
    imported = h.temp / "imported"
    result = h.command(h.setup, "init", "--no-relay", "--data-dir", imported, "--url", h.origin,
                       "--tls-cert", h.cert, "--tls-key", h.data / "tls-key.pem")
    assert (imported / "tls-cert.pem").read_bytes() == h.cert.read_bytes()
    invitation = (imported / "registration-invite.txt").read_text().strip()
    assert invitation.encode() not in result.stdout and b"PRIVATE KEY" not in result.stdout
    # 在同一服务上验证邀请码原子消费，以及重启不复活已消费邀请码。
    h.stop()
    config = json.loads(h.config.read_text())
    config["registration_mode"] = "invite"
    config["invite_hashes"] = [hashlib.sha256(invitation.encode()).hexdigest()]
    h.config.write_text(json.dumps(config), encoding="utf-8")
    h.start()
    h.clear_rates()
    h.request("POST", "/v0/auth/register", {"username": "invited", "password": h.password, "invite_code": invitation}, status=201)
    h.request("POST", "/v0/auth/register", {"username": "second_invite", "password": h.password, "invite_code": invitation}, status=403, code="INVITE_INVALID")
    h.stop()
    h.start()
    h.request("POST", "/v0/auth/register", {"username": "restart_invite", "password": h.password, "invite_code": invitation}, status=403, code="INVITE_INVALID")
    h.stop()
    config["registration_mode"] = "closed"
    h.config.write_text(json.dumps(config), encoding="utf-8")
    h.start()
    h.request("POST", "/v0/auth/register", {"username": "closed_signup", "password": h.password}, status=403, code="REGISTRATION_CLOSED")
