# SPDX-License-Identifier: AGPL-3.0-only
"""仅 GitHub-hosted：配置加载、启动失败传播与完整携票 UDP 数据报。"""
import json
import os
import socket
import subprocess
import struct
import tempfile
import time
from harness import Harness, port
from punch_fixture import KEY, b64, claims, packet, sign


def check(root, binaries):
    assert os.environ.get("GITHUB_ACTIONS") == "true"
    assert os.environ.get("RUNNER_ENVIRONMENT") == "github-hosted"
    with tempfile.TemporaryDirectory(prefix="onexus-punch-") as temp:
        udp_port = port(udp=True)
        public = [{"host": "punch.example.invalid", "port": 443, "transport": "udp"}]

        def configure(h):
            config = json.loads(h.config.read_text(encoding="utf-8"))
            config.update(punch_bind=f"127.0.0.1:{udp_port}", punch_ticket_secret=b64(KEY),
                          punch_public_endpoints=public)
            h.config.write_text(json.dumps(config), encoding="utf-8")
            h.command(h.server, "check", "--config", h.config)
            # 监听被占用时 serve 必须直接失败，不能宣告启用后继续提供 HTTPS。
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as occupied:
                occupied.bind(("127.0.0.1", udp_port))
                failed = h.command(h.server, "serve", "--config", h.config, success=False)
                assert "HTTPS 控制面已启动".encode() not in failed.stdout
            # 三个环境变量覆盖配置文件，公开身份可使用 DNS 与映射后的不同端口。
            saved = dict(config)
            for key in ("punch_bind", "punch_ticket_secret", "punch_public_endpoints"):
                config.pop(key)
            h.config.write_text(json.dumps(config), encoding="utf-8")
            result = subprocess.run([str(h.server), "check", "--config", str(h.config)],
                                    env={**os.environ, "PUNCH_BIND": saved["punch_bind"],
                                         "PUNCH_TICKET_SECRET": saved["punch_ticket_secret"],
                                         "PUNCH_PUBLIC_ENDPOINTS": json.dumps(public)},
                                    capture_output=True, timeout=30)
            assert result.returncode == 0, "环境变量配置检查失败"
            h.config.write_text(json.dumps(saved), encoding="utf-8")

        h = Harness(root, binaries, temp, before_start=configure)
        try:
            def probe(endpoints, extra=b""):
                payload = {**claims(), "exp": int(time.time()) + 30, "eps": endpoints}
                return packet(sign(payload)) + extra

            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
                client.bind(("127.0.0.1", 0))
                client.settimeout(1)
                request = probe(public)
                assert len(request) <= 576
                client.sendto(request, ("127.0.0.1", udp_port))
                response, _ = client.recvfrom(577)
                assert response[:2] == b"\x01\x01" and response[8:20] == request[8:20]
                assert struct.unpack("!H", response[26:28])[0] ^ 0x2112 == client.getsockname()[1]
                wrong = [{**public[0], "host": "other.example.invalid"}]
                for rejected in (probe(wrong), request + bytes(577 - len(request))):
                    client.sendto(rejected, ("127.0.0.1", udp_port))
                    try:
                        client.recvfrom(577)
                    except socket.timeout:
                        pass
                    else:
                        raise AssertionError("错误公开身份或超预算数据报得到响应")
            print("punch 云端配置/环境覆盖/启动失败传播/公开身份及携票 UDP 验证通过")
        finally:
            h.close()
