# SPDX-License-Identifier: AGPL-3.0-only
"""共用公开契约的正负用例，调用真实 TLS listener。"""
import json
import time
import uuid
from harness import b64, unb64


def check(h):
    h.request("GET", "/v0/health")
    caps = h.request("GET", "/v0/capabilities")
    assert caps["implementation"] == "rust_server" and not caps["features"]["relay"]
    a = h.account("account_a")
    b = h.account("account_b")
    h.request("GET", "/v0/account", token=a)
    h.request("POST", "/v0/auth/login", {"username": "account_a", "password": "wrong-password-123"}, status=401, code="INVALID_CREDENTIALS")
    h.request("POST", "/v0/auth/login", {"username": "unknown_user", "password": "wrong-password-123"}, status=401, code="INVALID_CREDENTIALS")
    h.request("POST", "/v0/auth/register", {"username": "account_a", "password": h.password}, status=409, code="USERNAME_TAKEN")
    source, target, third = [h.enroll(a) for _ in range(3)]
    other = h.enroll(b)
    h.request("POST", "/v0/devices", target["registration"], a, status=410, code="CHALLENGE_EXPIRED")
    h.request("GET", f"/v0/devices/{source['id']}", token=b, status=404)
    h.request("GET", "/v0/devices", token=source["token"])
    h.request("GET", f"/v0/devices/{source['id']}", token=a)
    h.request("PATCH", f"/v0/devices/{source['id']}", {"display_name": "已改名"}, a)
    page = h.request("GET", "/v0/devices?limit=1", token=a)
    assert "next_cursor" in page
    h.request("GET", "/v0/devices?limit=1&cursor=" + page["next_cursor"], token=a)
    h.request("GET", "/v0/devices?cursor=" + page["next_cursor"], token=b, status=410, code="CURSOR_EXPIRED")
    h.request("GET", "/v0/devices?limit=51", token=a, status=400)
    h.request("GET", "/v0/account", token=source["token"], status=403)
    h.request("PUT", f"/v0/devices/{target['id']}/lease", {"accepting_sessions": True, "listen_window_seconds": 120}, a, status=403)
    h.clear_rates()
    h.lease(source, False)
    lease = h.lease(target)
    h.request("PUT", f"/v0/devices/{target['id']}/lease", {"accepting_sessions": True, "listen_window_seconds": 120}, target["token"], status=429)
    h.clear_rates()
    assert h.lease(target)["listening_until"] == lease["listening_until"], "续租不得延长监听窗口"
    h.request("POST", "/v0/sessions", {"target_username": "account_b", "target_device_code": other["code"], "wire_version": "ornova/0.2", "requested_grant": "media_session"}, source["token"], status=401, code="INVALID_CREDENTIALS", idem=uuid.uuid4().hex)
    pending = h.session(source, target)
    sid = pending["session_id"]
    assert pending["state"] == "accepted" and "admission" in pending
    h.request("GET", f"/v0/sessions/{sid}", token=a, status=403)
    h.request("GET", f"/v0/sessions/{sid}", token=third["token"], status=404)
    h.request("POST", f"/v0/sessions/{sid}/accept", {"expected_revision": 1}, source["token"], status=403, idem=uuid.uuid4().hex)
    h.request("PUT", f"/v0/sessions/{sid}/candidates", {"candidate_generation": 1, "transport_identity": h.transport_identity(source), "candidates": []}, source["token"])
    h.request("POST", f"/v0/sessions/{sid}/reject", {"expected_revision": 1}, target["token"], status=409, idem=uuid.uuid4().hex)
    h.request("GET", "/v0/mailbox", token=source["token"])
    h.clear_rates()
    idem = uuid.uuid4().hex
    pending = h.session(source, target, idem)
    assert h.session(source, target, idem)["session_id"] == pending["session_id"]
    h.request("POST", "/v0/sessions", {"target_device_id": third["id"], "wire_version": "ornova/0.2", "requested_grant": "diagnostic_echo"}, source["token"], status=409, code="IDEMPOTENCY_CONFLICT", idem=idem)
    sid = pending["session_id"]
    h.request("POST", f"/v0/sessions/{sid}/accept", {"expected_revision": 2}, target["token"], status=409, idem=uuid.uuid4().hex)
    accept_key = uuid.uuid4().hex
    accepted = h.request("POST", f"/v0/sessions/{sid}/accept", {"expected_revision": 1}, target["token"], idem=accept_key)
    replay = h.request("POST", f"/v0/sessions/{sid}/accept", {"expected_revision": 1}, target["token"], idem=accept_key)
    assert replay["admission"] == accepted["admission"]
    candidate = {"candidate_generation": 1, "transport_identity": h.transport_identity(source), "candidates": [{"kind": "host", "transport": "udp", "address": "127.0.0.1", "port": 15000, "expires_at": int(time.time()) + 55}]}
    h.request("PUT", f"/v0/sessions/{sid}/candidates", candidate, source["token"])
    h.request("PUT", f"/v0/sessions/{sid}/candidates", candidate, source["token"])
    h.clear_rates()
    h.request("PUT", f"/v0/sessions/{sid}/candidates", {"candidate_generation": 1, "transport_identity": h.transport_identity(source), "candidates": []}, source["token"], status=409)
    value = h.request("GET", f"/v0/sessions/{sid}", token=target["token"])
    assert value["candidate_sets"][0]["candidates"][0]["port"] == 15000
    h.request("GET", "/v0/sessions?limit=1", token=source["token"])
    mailbox = h.request("GET", "/v0/mailbox?limit=1", token=target["token"])
    h.clear_rates()
    h.request("GET", "/v0/mailbox?cursor=" + mailbox["next_cursor"], token=source["token"], status=410, code="CURSOR_EXPIRED")
    close = h.request("POST", f"/v0/sessions/{sid}/close", {"reason": "coordination_complete"}, source["token"], idem=uuid.uuid4().hex)
    assert close["state"] == "closed" and "admission" not in close and "candidate_sets" not in close
    replay = h.request("POST", f"/v0/sessions/{sid}/accept", {"expected_revision": 1}, target["token"], idem=accept_key)
    assert replay["state"] == "closed" and "admission" not in replay
    h.clear_rates()
    restored = h.enroll(a, source["identity"], expected=200)
    h.request("GET", "/v0/devices", token=source["token"], status=401)
    h.request("DELETE", f"/v0/devices/{third['id']}", token=a, status=204)
    h.request("DELETE", f"/v0/devices/{third['id']}", token=a, status=204)
    h.request("GET", "/v0/devices", token=third["token"], status=401)
    h.request("POST", "/v0/device_challenges", third["identity"][1], b, status=409, code="DEVICE_ID_CONFLICT")
    # 设备恢复必须关闭仍在协调的会话，并使旧 token 失效。
    h.clear_rates()
    h.lease(restored, False)
    h.lease(target)
    active = h.session(restored, target)
    h.request("POST", f"/v0/sessions/{active['session_id']}/accept", {"expected_revision": 1}, target["token"], idem=uuid.uuid4().hex)
    newer = h.enroll(a, restored["identity"], expected=200)
    terminated = h.request("GET", f"/v0/sessions/{active['session_id']}", token=target["token"])
    assert terminated["state"] == "closed" and terminated["close_reason"] == "device_revoked" and "admission" not in terminated
    h.request("GET", "/v0/devices", token=restored["token"], status=401)
    restored = newer
    # 新增媒体操作加入同一真实HTTP覆盖统计，完整生命周期另由共享场景验收。
    h.clear_rates()
    media = h.request("POST", "/v0/sessions", {"target_device_id": target["id"], "wire_version": "ornova/0.2", "requested_grant": "media_session"}, restored["token"], status=201, idem=uuid.uuid4().hex)
    media_path = f"/v0/sessions/{media['session_id']}"
    h.request("POST", media_path + "/accept", {"expected_revision": 1, "expected_grant": "media_session"}, target["token"], idem=uuid.uuid4().hex)
    renewed = h.request("PUT", media_path + "/lease", {"expected_grant": "media_session", "lease_generation": 1}, restored["token"])
    assert renewed["media_lease"]["initiator_generation"] == 1
    assert h.request("GET", "/v0/relay/config")["enabled"] is False
    assert h.request("GET", "/v0/relay/registry")["verification"] == "unverified"
    h.request("PUT", media_path + "/relay", {"expected_grant":"media_session"}, restored["token"], status=422, code="RELAY_UNAVAILABLE")
    h.request("DELETE", media_path + "/relay", token=target["token"], status=422, code="RELAY_UNAVAILABLE")
    assert h.request("DELETE", media_path + "/lease", token=target["token"])["state"] == "closed"
    h.clear_rates()
    h.lease(other)
    invite = h.request("POST", f"/v0/devices/{other['id']}/assist_code", {}, other["token"])
    body = {"target_username": "account_b", "target_device_code": invite["verification_code"], "wire_version": "ornova/0.2", "requested_grant": "media_session"}
    key = uuid.uuid4().hex
    cross = h.request("POST", "/v0/sessions", body, restored["token"], status=201, idem=key)
    assert cross["assist_challenge_id"] == invite["challenge_id"]
    assert h.request("POST", "/v0/sessions", body, restored["token"], status=201, idem=key)["session_id"] == cross["session_id"]
    h.request("POST", "/v0/sessions", body, restored["token"], status=401, idem=uuid.uuid4().hex)
    h.request("PUT", f"/v0/sessions/{cross['session_id']}/lease", {"expected_grant":"media_session","lease_generation":1}, other["token"])
    qr = h.request("POST", "/v0/auth/qr_login", {"device_name":"测试桌面"}, status=201)
    path = "/v0/auth/qr_login/" + qr["request_id"]
    preview = h.request("GET", path, token=b)
    h.request("POST", path+"/approve", {"account_id":preview["account"]["account_id"], "verification_code":qr["verification_code"]}, b)
    claim = {"claim_secret":qr["claim_secret"]}
    login = h.request("POST", path+"/poll", claim, headers={"Prefer": "persistent-session"})
    assert login["state"] == "complete"
    refresh = {"refresh_token": login["login"]["refresh_token"]}
    renewed = h.request("POST", "/v0/auth/refresh", refresh)
    assert renewed["account"]["account_id"] == preview["account"]["account_id"]
    h.request("POST", "/v0/auth/revoke", refresh, status=204)
    h.request("POST", "/v0/auth/refresh", refresh, status=401)
    h.request("POST", path+"/poll", claim, status=410)
    second = h.request("POST", "/v0/auth/qr_login", {"device_name":"取消登录"}, status=201)
    h.request("POST", "/v0/auth/qr_login/"+second["request_id"]+"/cancel", {"claim_secret":second["claim_secret"]})
    h.request("POST", "/v0/auth/logout", token=b, status=204)
    h.request("GET", "/v0/account", token=b, status=401)
    h.clear_rates()
    h.request("POST", f"/v0/sessions/{cross['session_id']}/punch_grants",
              {"probe_public_key": "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"},
              restored["token"], status=503, code="PUNCH_UNAVAILABLE")
    from sponsored_routes import check as check_sponsored
    check_sponsored(h, restored, other, "account_b")
    expected = {op["operationId"] for methods in h.spec["paths"].values()
                for method, op in methods.items() if method in ("get", "post", "put", "patch", "delete")
                and ("rust_server" in op["x-implementations"] or op["operationId"] == "issue_punch_grant")}
    assert expected <= h.covered, expected - h.covered
    return a, restored, target
