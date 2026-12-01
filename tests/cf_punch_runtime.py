# SPDX-License-Identifier: AGPL-3.0-only
"""仅 GitHub-hosted Linux：隔离 Wrangler/D1、Rust 服务与真实 HTTPS/UDP。"""
import http.client
import json
import os
from pathlib import Path
import secrets
import signal
import socket
import ssl
import subprocess
import sys
import time

from cf_punch_checks import CheckError, check_response, digest, packet, require


def require_cloud():
    require(os.environ.get("GITHUB_ACTIONS") == "true"
            and os.environ.get("RUNNER_ENVIRONMENT") == "github-hosted"
            and sys.platform == "linux", "github_hosted_linux_required")


class Api:
    def __init__(self, port, cert):
        self.port = port
        self.origin = f"https://127.0.0.1:{port}"
        self.context = ssl.create_default_context(cafile=str(cert))
        self.last_hash = None

    def call(self, method, path, body=None, token=None, status=200, code=None, idem=False, timeout=8):
        connection = http.client.HTTPSConnection("127.0.0.1", self.port, context=self.context, timeout=timeout)
        headers = {"Content-Type": "application/json"}
        if token:
            headers["Authorization"] = "Bearer " + token
        if idem:
            headers["Idempotency-Key"] = secrets.token_hex(16)
        try:
            connection.request(method, path, json.dumps(body) if body is not None else None, headers)
            response = connection.getresponse()
            raw = response.read()
            self.last_hash = digest(raw)
            require(response.status == status, f"http_expected_{status}_received_{response.status}")
            require(response.getheader("Cache-Control") == "no-store", "http_cache_control")
            value = json.loads(raw) if raw else None
            if code:
                require(value["error"]["code"] == code, "http_error_code")
            return value
        finally:
            connection.close()


def probe(client, ticket, endpoint, accepted=True):
    transaction = secrets.token_bytes(12)
    request = packet(ticket, transaction)
    result = {"ticket_sha256": digest(ticket), "request_sha256": digest(request),
              "request_bytes": len(request), "transaction_id": transaction.hex(),
              "destination_endpoint": list(endpoint)}
    client.sendto(request, endpoint)
    try:
        response, sender = client.recvfrom(65535)
    except socket.timeout:
        require(not accepted, "valid_probe_timed_out")
        return {**result, "silent": True, "timeout_seconds": client.gettimeout()}
    require(accepted, "rejected_probe_received_datagram")
    return {**result, **check_response(response, transaction, sender, endpoint, client.getsockname())}


class Runtime:
    def __init__(self, root, binaries, temp):
        require_cloud()
        self.root, self.binaries, self.temp = Path(root), Path(binaries), Path(temp)
        self.processes = []
        self.ports = set()
        self.env = {key: value for key, value in os.environ.items() if not key.startswith("PUNCH_")}
        self.env.update(CI="true", WRANGLER_SEND_METRICS="false", NO_COLOR="1")
        self.wrangler = ["node", str(self.root / "cf-edge/node_modules/wrangler/bin/wrangler.js")]

    def port(self, udp=False):
        while True:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM if udp else socket.SOCK_STREAM) as sock:
                sock.bind(("127.0.0.1", 0))
                port = sock.getsockname()[1]
            if port not in self.ports:
                self.ports.add(port)
                return port

    def start(self, args, cwd=None):
        # 原始 CLI 输出可能含配置；不写入日志或 artifact。诊断由固定阶段代码提供。
        process = subprocess.Popen([str(arg) for arg in args], cwd=cwd or self.root,
                                   env=self.env, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                   stderr=subprocess.DEVNULL, start_new_session=True)
        self.processes.append(process)
        return process

    def stop(self, process):
        try:
            os.killpg(process.pid, signal.SIGTERM)
        except ProcessLookupError:
            pass
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            pass
        finally:
            # Wrangler 的子进程可能比父进程晚退出；即使父进程已退出也清理整个组。
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            process.wait(timeout=5)
        self.processes.remove(process)

    def command(self, args, cwd=None):
        process = self.start(args, cwd)
        try:
            require(process.wait(timeout=90) == 0, "runtime_command_failed")
        finally:
            self.stop(process)

    def close(self):
        failures = 0
        for process in list(reversed(self.processes)):
            try:
                self.stop(process)
            except Exception:
                failures += 1
        require(failures == 0, "process_cleanup_failed")

    def alive(self):
        require(all(process.poll() is None for process in self.processes), "runtime_process_exited")

    def ready(self, process, api):
        deadline = time.monotonic() + 60
        while time.monotonic() < deadline:
            require(process.poll() is None, "runtime_start_failed")
            try:
                health = api.call("GET", "/v0/health", timeout=.5)
                require(health["status"] == "ok", "health_not_ok")
                return
            except (OSError, http.client.HTTPException, CheckError):
                time.sleep(.1)
        raise CheckError("runtime_start_timeout")

    def rust(self, label, secret, public):
        data = self.temp / label
        port = self.port()
        self.command([self.binaries / "onexus-setup", "init", "--no-relay", "--data-dir", data,
                      "--url", f"https://127.0.0.1:{port}", "--bind", f"127.0.0.1:{port}",
                      "--registration", "open"])
        config_path = data / "config.json"
        config = json.loads(config_path.read_text(encoding="utf-8"))
        config.update(punch_bind=f"127.0.0.1:{public['port']}", punch_ticket_secret=secret,
                      punch_public_endpoints=[public])
        config_path.write_text(json.dumps(config), encoding="utf-8")
        self.command([self.binaries / "onexus-server", "check", "--config", config_path])
        process = self.start([self.binaries / "onexus-server", "serve", "--config", config_path])
        api = Api(port, data / "tls-cert.pem")
        self.ready(process, api)
        return {"process": process, "config_path": config_path, "config": config, "api": api}

    def advertise(self, service, public):
        self.stop(service["process"])
        service["config"]["punch_public_endpoints"] = [public]
        service["config_path"].write_text(json.dumps(service["config"]), encoding="utf-8")
        service["process"] = self.start([self.binaries / "onexus-server", "serve",
                                         "--config", service["config_path"]])
        self.ready(service["process"], service["api"])

    def cf(self, secret, endpoints, certificate, private_key):
        edge = self.root / "cf-edge"
        config_dir = self.temp / "cf"
        config_dir.mkdir(mode=0o700)
        port = self.port()
        api = Api(port, certificate)
        production = json.loads((edge / "wrangler.jsonc").read_text(encoding="utf-8"))
        config = {"name": "onexus-cf-punch-test", "main": str(edge / "src/index.ts"),
                  "compatibility_date": production["compatibility_date"],
                  "compatibility_flags": ["nodejs_compat"],
                  "vars": {"PUBLIC_ORIGIN": api.origin, "REGISTRATION_MODE": "open",
                           "DEPLOYMENT_MODE": "public", "CORS_ORIGINS": "",
                           "PUNCH_UDP_ENDPOINTS": json.dumps(endpoints)},
                  "d1_databases": [{"binding": "DB", "database_name": "onexus-cf-punch-test",
                                    "database_id": "00000000-0000-0000-0000-000000000303",
                                    "migrations_dir": str(edge / "migrations")}]}
        config_path = config_dir / "wrangler.json"
        config_path.write_text(json.dumps(config), encoding="utf-8")
        secrets_file = config_dir / ".dev.vars"
        secrets_file.write_text("PUNCH_TICKET_SECRET=" + secret + "\n", encoding="utf-8")
        secrets_file.chmod(0o600)
        flags = ["--config", config_path, "--persist-to", config_dir / "state"]
        self.command([*self.wrangler, "d1", "migrations", "apply", "DB", "--local", *flags], edge)
        process = self.start([*self.wrangler, "dev", "--local", *flags,
                              "--ip", "127.0.0.1", "--port", str(port), "--local-protocol", "https",
                              "--https-cert-path", certificate, "--https-key-path", private_key,
                              "--log-level", "error"], edge)
        self.ready(process, api)
        return api


def metadata(root, binaries):
    head = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=root, timeout=10).decode().strip()
    paths = [*root.glob("cf-edge/src/*"), *root.glob("cf-edge/migrations/*.sql"),
             *root.glob("server/src/**/*.rs"), *root.glob("tests/cf_punch_*.py"),
             root / ".github/workflows/cf-punch-udp-control2.yml", root / "Cargo.lock",
             root / "cf-edge/package.json", root / "cf-edge/package-lock.json", root / "cf-edge/wrangler.jsonc"]
    hashes = {path.relative_to(root).as_posix(): digest(path.read_bytes()) for path in sorted(paths) if path.is_file()}
    lock = json.loads((root / "cf-edge/package-lock.json").read_text(encoding="utf-8"))
    versions = {}
    for name in ("wrangler", "miniflare", "workerd"):
        installed = json.loads((root / f"cf-edge/node_modules/{name}/package.json").read_text(encoding="utf-8"))
        versions[name] = lock["packages"][f"node_modules/{name}"]["version"]
        require(installed["version"] == versions[name], "runtime_dependency_version_mismatch")
    return {"run_id": os.environ["GITHUB_RUN_ID"], "run_attempt": os.environ["GITHUB_RUN_ATTEMPT"],
            "repository": os.environ["GITHUB_REPOSITORY"], "runner_environment": os.environ["RUNNER_ENVIRONMENT"],
            "event_sha": os.environ["GITHUB_SHA"], "source_sha": os.environ.get("CF_PUNCH_SOURCE_SHA") or head,
            "checkout_head": head, "source_sha256": hashes, "runtime_versions": versions,
            "binary_sha256": {name: digest((binaries / name).read_bytes())
                              for name in ("onexus-server", "onexus-setup")}}
