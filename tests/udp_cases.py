# SPDX-License-Identifier: AGPL-3.0-only
"""独立协调器只运行 STUN，拒绝未知报文并限制放大与请求数。"""
import socket
import struct
import subprocess
import time
from harness import port


def check(h):
    bind = port(udp=True)
    absent = h.temp / "coordinator-must-not-create"
    process = subprocess.Popen([str(h.server), "serve", "--mode", "coordinator", "--udp-bind", f"127.0.0.1:{bind}", "--config", str(absent)], stdout=h.log, stderr=h.log)
    try:
        transaction = bytes(range(12))
        request = struct.pack("!HHI", 1, 0, 0x2112A442) + transaction
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.bind(("127.0.0.1", 0))
            sock.settimeout(.2)
            response = None
            for _ in range(30):
                sock.sendto(request, ("127.0.0.1", bind))
                try:
                    response, peer = sock.recvfrom(1201)
                    break
                except OSError:
                    time.sleep(.05)
            assert response is not None and response[:2] == b"\x01\x01", "STUN 未成功回应"
            assert response[8:20] == transaction and len(response) <= len(request) * 3
            kind, length = struct.unpack("!HH", response[20:24])
            assert kind == 0x20 and length == 8
            mapped_port = struct.unpack("!H", response[26:28])[0] ^ 0x2112
            mapped_ip = bytes(a ^ b for a, b in zip(response[28:32], b"\x21\x12\xa4\x42"))
            assert mapped_port == sock.getsockname()[1] and mapped_ip == socket.inet_aton("127.0.0.1")
            for packet in (b"invalid", request + b"\0", b"x" * 1201, response):
                sock.sendto(packet, ("127.0.0.1", bind))
                try:
                    sock.recvfrom(1201)
                except OSError:
                    pass
                else:
                    raise AssertionError("协调器响应了无效或非 Binding 请求")
            received = 0
            for _ in range(65):
                sock.sendto(request, ("127.0.0.1", bind))
                try:
                    sock.recvfrom(1201)
                    received += 1
                except OSError:
                    pass
            assert 0 < received < 60, "STUN IP 限频未生效"
        assert not absent.exists(), "协调模式不应创建账号配置"
    finally:
        process.terminate()
        process.wait(timeout=10)
