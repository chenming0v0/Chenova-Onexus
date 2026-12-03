# SPDX-License-Identifier: AGPL-3.0-only
"""GitHub 云端通过真实 HTTPS 验证注册密码策略与登录边界。"""
import os
from pathlib import Path
import sys
import tempfile
from harness import Harness


def check(h):
    accepted = ["Abcdefghi!", "Abcdefghi.", "Ab!" + "x" * 125, "Ab!" + "😀" * 7, " Abcdefg! "]
    rejected = ["Abcdefgh!", "Ab!" + "x" * 126, "abcdefghi!", "ABCDEFGHI!", "Abcdefghij", "Abcdefghi ", "Abcdefghi。"]
    for i, password in enumerate(accepted):
        h.clear_rates()
        body = {"username": f"password_ok_{i}", "password": password}
        h.request("POST", "/v0/auth/register", body, status=201)
        assert h.request("POST", "/v0/auth/login", body)["account"]["username"] == body["username"]
    for i, password in enumerate(rejected):
        h.clear_rates()
        body = {"username": f"password_bad_{i}", "password": password}
        h.request("POST", "/v0/auth/register", body, status=400, code="INVALID_REQUEST")
        assert h.fixture("SELECT count(*) FROM accounts WHERE username=?", (body["username"],))[0][0] == 0
    h.clear_rates()
    h.request("POST", "/v0/auth/register", {"username": "辰林", "password": accepted[0]}, status=400)
    h.request("POST", "/v0/auth/login", {"username": "password_ok_0", "password": "old-lowercase-password"}, status=401, code="INVALID_CREDENTIALS")


if __name__ == "__main__":
    assert os.environ.get("GITHUB_ACTIONS") == "true" and os.environ.get("RUNNER_ENVIRONMENT") == "github-hosted"
    root = Path(__file__).resolve().parents[1]
    with tempfile.TemporaryDirectory(prefix="onexus-password-") as temp:
        harness = Harness(root, sys.argv[1], temp)
        try:
            check(harness)
        finally:
            harness.close()
    print("真实 HTTPS 注册密码策略与登录边界验证通过。")
