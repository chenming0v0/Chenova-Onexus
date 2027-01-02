# SPDX-License-Identifier: AGPL-3.0-only
"""验证真实容器初始化、账号、持久卷重启和 SIGTERM；不访问 Cloudflare。"""
import json
import subprocess
import sys
import time
import uuid


def docker(*args, check=True):
    return subprocess.run(["docker", *args], check=check, capture_output=True, text=True, timeout=60).stdout.strip()


def main():
    image = sys.argv[1] if len(sys.argv) > 1 else "onexus-rust-d1:review"
    name = "onexus-smoke-" + uuid.uuid4().hex[:12]
    volume = name + "-data"
    docker("volume", "create", volume)

    def request(path, *args):
        return json.loads(docker("exec", name, "curl", "--fail", "--silent", "--insecure", *args, "https://127.0.0.1:8443" + path))

    def ready():
        for _ in range(60):
            try:
                if request("/v0/health")["status"] == "ok":
                    return
            except (subprocess.CalledProcessError, json.JSONDecodeError):
                time.sleep(0.5)
        raise AssertionError("容器未就绪")

    try:
        docker("run", "-d", "--name", name, "--read-only", "--cap-drop=ALL", "--security-opt=no-new-privileges:true", "--mount", f"type=volume,source={volume},target=/var/lib/onexus", "--tmpfs", "/tmp:mode=1777,size=32m", "-e", "ONEXUS_HTTPS_ORIGIN=https://localhost:8443", image)
        ready()
        assert docker("exec", name, "id", "-u") == "10001"
        invite = docker("exec", name, "cat", "/var/lib/onexus/state/registration-invite.txt")
        credentials = {"username": "docker_smoke", "password": "TempDocker123!"}
        account = request("/v0/auth/register", "-H", "Content-Type: application/json", "-d", json.dumps({**credentials, "invite_code": invite}))
        login = request("/v0/auth/login", "-H", "Content-Type: application/json", "-d", json.dumps(credentials))
        config = docker("exec", name, "cat", "/var/lib/onexus/state/config.json")
        started = time.monotonic()
        docker("stop", "--time", "12", name)
        assert docker("inspect", "--format", "{{.State.ExitCode}}", name) == "0", "SIGTERM 必须优雅退出"
        assert time.monotonic() - started < 12, "容器停机不应依赖 SIGKILL"
        docker("start", name)
        ready()
        assert docker("exec", name, "cat", "/var/lib/onexus/state/config.json") == config
        restored = request("/v0/account", "-H", "Authorization: Bearer " + login["access_token"])
        assert restored["account_id"] == account["account_id"]
        print("PASS: 非 root、只读根目录、HTTPS、邀请码注册、登录、SIGTERM、持久卷重启和凭据保留")
    finally:
        docker("rm", "--force", name, check=False)
        docker("volume", "rm", volume, check=False)


if __name__ == "__main__":
    main()
