# SPDX-License-Identifier: AGPL-3.0-only
"""云端真实 HTTPS 测试工具；所有临时凭据只留在临时目录或内存。"""
import base64
from contextlib import closing
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import socket
import sqlite3
import ssl
import subprocess
import time
import uuid
import yaml
from jsonschema import Draft202012Validator, FormatChecker
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization


def b64(data):
    return base64.urlsafe_b64encode(data).decode().rstrip("=")


def unb64(text):
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def port(udp=False):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM if udp else socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


class Harness:
    def __init__(self, root, binaries, temp, before_start=None):
        self.root = Path(root)
        self.temp = Path(temp)
        suffix = ".exe" if os.name == "nt" else ""
        self.server = Path(binaries).resolve() / ("onexus-server" + suffix)
        self.setup = Path(binaries).resolve() / ("onexus-setup" + suffix)
        self.port = port()
        self.origin = f"https://127.0.0.1:{self.port}"
        self.data = self.temp / "data"
        self.process = None
        self.log = (self.temp / "server.log").open("wb")
        self.spec = yaml.safe_load((self.root / "openapi.yaml").read_text(encoding="utf-8"))
        self.covered = set()
        self.password = "Ci-password-" + uuid.uuid4().hex
        self.command(self.setup, "--help")
        self.command(self.server, "--version")
        self.command(self.setup, "init", "--no-relay", "--data-dir", self.data, "--url", self.origin,
                     "--bind", f"127.0.0.1:{self.port}", "--registration", "open")
        self.config = self.data / "config.json"
        self.cert = self.data / "tls-cert.pem"
        self.pin = hashlib.sha256(ssl.PEM_cert_to_DER_cert(self.cert.read_text())).hexdigest()
        self.context = ssl.create_default_context(cafile=str(self.cert))
        if before_start:
            before_start(self)
        self.start()

    def command(self, *args, success=True):
        result = subprocess.run([str(a) for a in args], capture_output=True, timeout=60)
        assert (result.returncode == 0) == success, "部署命令退出状态错误"
        return result

    def start(self):
        self.process = subprocess.Popen([str(self.server), "serve", "--config", str(self.config)], stdout=self.log, stderr=self.log)
        for _ in range(200):
            if self.process.poll() is not None:
                raise AssertionError("HTTPS 服务启动失败；检查云端编译和部署配置")
            try:
                with socket.create_connection(("127.0.0.1", self.port), timeout=.2):
                    return
            except OSError:
                time.sleep(.05)
        raise AssertionError("HTTPS 服务未就绪")

    def stop(self):
        if self.process is not None and self.process.poll() is None:
            self.process.terminate()
            try:
                self.process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                self.process.kill()
                self.process.wait(timeout=5)

    def close(self):
        self.stop()
        self.log.close()

    def fixture(self, sql, args=()):
        # 只供隔离测试状态；真实 API 请求继续通过 TLS 进行。
        with closing(sqlite3.connect(self.data / "onexus.sqlite3", timeout=15)) as conn, conn:
            return conn.execute(sql, args).fetchall()

    def clear_rates(self):
        self.fixture("DELETE FROM rate_limits")

    def operation(self, method, path):
        path = path.split("?", 1)[0]
        for template, methods in self.spec["paths"].items():
            if method.lower() in methods and re.fullmatch(re.sub(r"\{[^}]+\}", "[^/]+", template), path):
                return methods[method.lower()]
        return None

    def request(self, method, path, body=None, token=None, status=200, code=None, idem=None,
                raw=None, headers=None, context=None, pin=None, validate=True):
        connection = http.client.HTTPSConnection("127.0.0.1", self.port, context=context or self.context, timeout=15)
        request_headers = dict(headers or {})
        if token:
            request_headers["Authorization"] = "Bearer " + token
        if idem:
            request_headers["Idempotency-Key"] = idem
        payload = raw
        if body is not None:
            payload = json.dumps(body, ensure_ascii=False).encode()
            request_headers.setdefault("Content-Type", "application/json")
        try:
            connection.connect()
            actual = hashlib.sha256(connection.sock.getpeercert(binary_form=True)).hexdigest()
            if actual != (pin or self.pin):
                raise ssl.SSLError("证书指纹不一致，业务请求未发送")
            connection.request(method, path, body=payload, headers=request_headers)
            response = connection.getresponse()
            data = response.read()
            assert response.status == status, f"{method} {path.split('?')[0]}: HTTP {response.status}, expected {status}"
            assert response.getheader("Cache-Control") == "no-store", "缺少 no-store"
            assert re.fullmatch(r"[0-9a-f]{32}", response.getheader("X-Request-Id", "")), "请求 ID 格式错误"
            if status == 401:
                assert response.getheader("WWW-Authenticate"), "401 缺少认证挑战"
            if status == 429:
                assert int(response.getheader("Retry-After", "0")) >= 1, "429 缺少等待秒数"
            if status == 204:
                assert not data, "204 不应包含正文"
                value = None
            else:
                value = json.loads(data)
            if code:
                assert value["error"]["code"] == code, "错误码不符合契约"
            op = self.operation(method, path)
            if op:
                self.covered.add(op["operationId"])
            if validate and value is not None:
                self.validate_response(op, status, value)
            return value
        finally:
            connection.close()

    def validate_response(self, op, status, value):
        if status >= 400:
            schema = {"$ref": "#/components/schemas/ApiError"}
        else:
            assert op is not None, "成功路由不在正式契约中"
            schema = op["responses"][str(status)]
            if "$ref" in schema:
                schema = self.spec["components"]["responses"][schema["$ref"].split("/")[-1]]
            schema = schema["content"]["application/json"]["schema"]
        validator = Draft202012Validator({**schema, "components": self.spec["components"]}, format_checker=FormatChecker())
        error = next(validator.iter_errors(value), None)
        if error is not None:
            raise AssertionError(f"{op['operationId']} HTTP {status} 字段 {list(error.absolute_path)} 不满足 {error.validator}")

    def account(self, name):
        self.request("POST", "/v0/auth/register", {"username": name, "password": self.password}, status=201)
        value = self.request("POST", "/v0/auth/login", {"username": name, "password": self.password})
        return value["access_token"]

    def identity(self):
        key = Ed25519PrivateKey.generate()
        public = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        return key, {"device_id": hashlib.sha256(b"ornova/device/v0\0" + public).hexdigest(),
                     "identity_key": {"algorithm": "Ed25519", "public_key": b64(public)}}

    def enroll(self, account, identity=None, expected=201):
        key, request = identity or self.identity()
        challenge = self.request("POST", "/v0/device_challenges", request, account, status=201)
        raw = unb64(challenge["signing_input"])
        origin = challenge["normalized_https_origin"].encode()
        subject = challenge["account_subject"].encode()
        expected_input = (b"ornova/register/v0\0" + bytes.fromhex(challenge["server_instance_id"])
                          + len(origin).to_bytes(2, "big") + origin + len(subject).to_bytes(2, "big") + subject
                          + bytes.fromhex(challenge["challenge_id"]) + unb64(challenge["nonce"])
                          + challenge["expires_at"].to_bytes(8, "big") + bytes.fromhex(request["device_id"])
                          + unb64(request["identity_key"]["public_key"]))
        assert raw == expected_input, "设备签名原文与共享契约不一致"
        body = {**request, "challenge_id": challenge["challenge_id"], "proof": b64(key.sign(raw)),
                "display_name": "云端验证设备", "platform": "windows"}
        value = self.request("POST", "/v0/devices", body, account, status=expected)
        return {"id": request["device_id"], "code": value["device"]["verification_code"], "token": value["device_token"], "identity": (key, request), "registration": body}

    def lease(self, device, accepting=True):
        body = {"accepting_sessions": accepting}
        if accepting:
            body["listen_window_seconds"] = 120
        return self.request("PUT", f"/v0/devices/{device['id']}/lease", body, device["token"])

    def transport_identity(self, device):
        fixture = json.loads((self.root / "tests/scenarios/transport-public.json").read_text())
        return {**fixture["transport_identity"], "server_name": f"d-{device['id'][:32]}.{device['id'][32:]}.devices.ornova.invalid"}

    def session(self, source, target, idem=None):
        return self.request("POST", "/v0/sessions", {"target_device_id": target["id"], "wire_version": "ornova/0.2", "requested_grant": "diagnostic_echo"},
                            source["token"], status=201, idem=idem or uuid.uuid4().hex)
