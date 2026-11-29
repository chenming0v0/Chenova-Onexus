#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""cf-edge 本地/线上真实 API 冒烟：注册、候选、寻址、会话、账号。"""

import base64
import hashlib
import json
import os
import sys
import urllib.request


def post(base, path, body, token=None):
    request = urllib.request.Request(
        base + path,
        data=json.dumps(body).encode(),
        headers={"content-type": "application/json"},
        method="POST",
    )
    if token:
        request.add_header("authorization", f"Bearer {token}")
    with urllib.request.urlopen(request, timeout=10) as response:
        text = response.read().decode()
        return response.status, json.loads(text) if text else None


def identity():
    public = os.urandom(32)
    device_id = hashlib.sha256(public).digest()[:16].hex()
    return device_id, base64.b64encode(public).decode()


def main():
    base = (sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:8791").rstrip("/")
    id_a, pub_a = identity()
    id_b, pub_b = identity()

    _, reg_a = post(base, "/v0/register", {
        "device_id": id_a, "ed25519_pub": pub_a, "name": "cf-smoke-a", "udp_port": 41001,
    })
    _, reg_b = post(base, "/v0/register", {
        "device_id": id_b, "ed25519_pub": pub_b, "name": "cf-smoke-b", "udp_port": 41002,
    })
    assert reg_a["ticket"] and reg_b["ticket"], "register 缺少 ticket"

    post(base, "/v0/candidates", {
        "candidates": [{"type": "srflx", "ip": "127.0.0.1", "port": 41002}],
    }, reg_b["ticket"])
    _, address = post(base, "/v0/address", {"target_device_id": id_b}, reg_a["ticket"])
    assert address["target"]["online"] is True, address
    assert address["target"]["candidates"], address

    _, session = post(base, "/v0/session", {
        "target_device_id": id_b,
        "local_candidates": [{"type": "srflx", "ip": "127.0.0.1", "port": 41001}],
    }, reg_a["ticket"])
    assert session["session_id"], session

    username = "cf_smoke_" + os.urandom(4).hex()
    status, account = post(base, "/v1/account/register", {
        "username": username, "password": "smoke-password-123",
    })
    assert status == 201 and account["account_id"], account
    _, login = post(base, "/v1/account/login", {
        "username": username, "password": "smoke-password-123",
    })
    assert login["session_token"], login

    print(f"CF-EDGE SMOKE OK: A={id_a} B={id_b} account={account['account_id']}")


if __name__ == "__main__":
    main()
