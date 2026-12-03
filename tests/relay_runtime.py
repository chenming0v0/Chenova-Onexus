# SPDX-License-Identifier: AGPL-3.0-only
"""仅在 GitHub 托管 Linux 的隔离网络命名空间运行真实 HTTPS + aioice TURN。"""
import asyncio
import json
import os
from pathlib import Path
import sys
import tempfile
import time
import uuid

from aioice import stun
from harness import Harness
from relay_data_cases import round_trip, stopped_pair, verify_data_paths, verify_rate_limit
from relay_lifetime_cases import verify_allocation_expiry
from relay_probe import Receiver, TurnProbe, denied, receive, request, stop_refresh, verify_data_codec


async def client(server, credentials):
    transport, protocol = await asyncio.get_running_loop().create_datagram_endpoint(
        lambda: TurnProbe(server, credentials.get("username"), credentials.get("password"), 600, 500), remote_addr=server)
    protocol.receiver = Receiver()
    try:
        await asyncio.wait_for(protocol.connect(), 5)
        return transport, protocol
    except BaseException:
        await stop_refresh(protocol)
        transport.close()
        raise


async def check(h, server):
    verify_data_codec()
    h.clear_rates()
    owner = h.account("relay_owner")
    source, target, third = [h.enroll(owner) for _ in range(3)]
    h.clear_rates()
    h.lease(target)
    h.lease(source, False)
    clients = []

    def create(grant="media_session"):
        h.clear_rates()
        h.lease(target)
        value = h.request("POST", "/v0/sessions", {"target_device_code": target["code"], "pairing_password": target["pairing_password"], "wire_version": "ornova/0.2", "requested_grant": grant}, source["token"], status=201, idem=uuid.uuid4().hex)
        return f"/v0/sessions/{value['session_id']}"

    def issue(path, device, status=200):
        return h.request("PUT", path + "/relay", {"expected_grant": "media_session"}, device["token"], status=status)

    def accept(path, grant="media_session"):
        return h.request("POST", path + "/accept", {"expected_revision": 1, "expected_grant": grant}, target["token"], idem=uuid.uuid4().hex)

    def renew(path, generation):
        for device in (source, target):
            h.request("PUT", path + "/lease", {"expected_grant": "media_session", "lease_generation": generation}, device["token"])

    async def allocated(credentials):
        result = await client(server, credentials)
        clients.append(result)
        return result[1]

    async def retire(*protocols):
        for protocol in protocols:
            await stop_refresh(protocol)
            protocol.transport.close()

    async def release(protocol):
        response, _ = await request(protocol, stun.Method.REFRESH, **{"LIFETIME": 0})
        assert response.attributes["LIFETIME"] == 0
        await retire(protocol)

    async def connected(path):
        accept(path)
        a, b = await allocated(issue(path, source)), await allocated(issue(path, target))
        await request(a, stun.Method.CREATE_PERMISSION, **{"XOR-PEER-ADDRESS": b.relayed_address})
        await request(b, stun.Method.CREATE_PERMISSION, **{"XOR-PEER-ADDRESS": a.relayed_address})
        await a.send_data(b"bind-a", b.relayed_address)
        assert await receive(b.indications) == (b"bind-a", a.relayed_address)
        await b.send_data(b"reverse", a.relayed_address)
        assert await receive(a.receiver) == (b"reverse", b.relayed_address)
        await round_trip(a, b)
        return a, b

    try:
        config = h.request("GET", "/v0/relay/config")
        assert config["enabled"] and config["allocation_lifetime_seconds"] == 600
        assert config["credential_ttl_seconds"] == 60
        assert config["max_peer_udp_payload"] == 1452 and config["dont_fragment"] is True
        assert h.request("GET", "/v0/capabilities")["features"]["relay"]
        assert h.request("GET", "/v0/relay/registry")["verification"] == "unverified"
        path = create()
        accept(path)
        candidate_expiry = int(time.time()) + 55
        candidates = [{"kind": kind, "transport": "udp", "address": address, "port": 50000, "expires_at": candidate_expiry}
                      for kind, address in (("host", "192.168.1.10"), ("srflx", "198.51.100.20"), ("relay", "11.76.0.1"))]
        h.request("PUT", path + "/candidates", {"candidate_generation": 1, "transport_identity": h.transport_identity(source), "candidates": candidates}, source["token"])
        published = h.request("GET", path, token=source["token"])
        assert published["candidate_sets"][0]["candidates"] == candidates
        for invalid_address in ("10.0.0.1", "2001:db8::1"):
            invalid = [{"kind": "relay", "transport": "udp", "address": invalid_address, "port": 50000, "expires_at": candidate_expiry}]
            h.request("PUT", path + "/candidates", {"candidate_generation": 2, "transport_identity": h.transport_identity(source), "candidates": invalid}, source["token"], status=400)
        h.request("POST", path + "/close", {"reason": "coordination_complete"}, source["token"], idem=uuid.uuid4().hex)
        path = create()
        issue(path, source, 409)
        issue(path, third, 404)
        h.request("PUT", path + "/relay", {"expected_grant": "media_session"}, owner, status=403)
        h.request("PUT", path + "/relay", {"expected_grant": "diagnostic_echo"}, source["token"], status=400)
        diagnostic = create("diagnostic_echo")
        accept(diagnostic, "diagnostic_echo")
        issue(diagnostic, source, 409)
        accept(path)
        credentials = issue(path, source)
        assert issue(path, source)["username"] == credentials["username"]
        await denied(client(server, {}))
        await denied(client(server, {**credentials, "password": "wrong-password"}))
        a = await allocated(credentials)
        b = await allocated(issue(path, target))
        assert a.relayed_address[0] == "11.76.0.1"
        await verify_data_paths(a, b)
        for peer in [("127.0.0.1", 9999), ("10.0.0.1", 9999), ("169.254.169.254", 80), ("11.76.0.1", 3478)]:
            await denied(request(a, stun.Method.CREATE_PERMISSION, **{"XOR-PEER-ADDRESS": peer}))
        # 同凭据多 socket 的实际分配配额，以及标准 Refresh=0 的释放和再利用。
        credentials = issue(path, source)
        extra = await allocated(credentials)
        await denied(client(server, credentials))
        await release(extra)
        extra = await allocated(credentials)
        await release(extra)
        response, _ = await request(a, stun.Method.REFRESH, **{"LIFETIME": 1})
        assert response.attributes["LIFETIME"] == 600
        await asyncio.sleep(1.2)
        await round_trip(a, b, b"refresh-minimum")
        await verify_rate_limit(a, b)
        h.clear_rates()
        h.request("DELETE", path + "/relay", token=source["token"])
        await stopped_pair(a, b)
        await denied(client(server, credentials))
        h.request("DELETE", path + "/relay", token=source["token"])
        h.request("DELETE", path + "/lease", token=target["token"])
        issue(path, source, 409)
        await retire(a, b)
        print("TURN 批准、鉴权、配额、Refresh=0/1、限流及 HTTP 凭据撤销通过", flush=True)

        # 双方真实续租；协调窗口不控制已批准媒体会话的 TURN 刷新。
        path = create()
        a, b = await connected(path)
        original = issue(path, source)
        remaining = original["credential_expires_at"] - int(time.time())
        assert 58 <= remaining <= 60
        sid = path.rsplit("/", 1)[1]
        h.fixture("UPDATE sessions SET coordination_expires_at=0,admission_expires_at=0 WHERE session_id=?", (sid,))
        renew(path, 1)
        assert issue(path, source)["username"] == original["username"]
        # 按真实 60 秒准入计时；不替换服务器时钟。
        await asyncio.sleep(31)
        renew(path, 2)
        await asyncio.sleep(31)
        renew(path, 3)
        await denied(client(server, original))
        response, _ = await request(a, stun.Method.REFRESH, **{"LIFETIME": 600})
        assert response.attributes["LIFETIME"] == 600
        await round_trip(a, b, b"admission-expired-existing-allocation")
        reissued = issue(path, source)
        assert reissued["username"] == original["username"]
        assert reissued["credential_expires_at"] > original["credential_expires_at"]
        extra = await allocated(reissued)
        await release(extra)
        await round_trip(a, b, b"lease-renewed")
        # 单端授权到期且无后续 HTTP 请求时，后台核对和逐包授权必须双向断流。
        h.fixture("UPDATE sessions SET expires_at=?,target_lease_expires_at=? WHERE session_id=?", (int(time.time()) - 1, int(time.time()) - 1, sid))
        await asyncio.sleep(2.2)
        await stopped_pair(a, b)
        issue(path, source, 410)
        await retire(a, b)
        print("TURN 60 秒准入、旧分配 Refresh、双方续租及后台到期断流通过", flush=True)

        # 使用仍能正常双向传输的会话，分别核验媒体租约撤销和会话关闭。
        for action in ("lease", "close"):
            path = create()
            a, b = await connected(path)
            old_a, old_b = issue(path, source), issue(path, target)
            if action == "lease":
                h.request("DELETE", path + "/lease", token=target["token"])
            else:
                h.request("POST", path + "/close", {"reason": "user_cancelled"}, source["token"], idem=uuid.uuid4().hex)
            await stopped_pair(a, b)
            for old in (old_a, old_b):
                await denied(client(server, old))
            issue(path, source, 409)
            await retire(a, b)
        print("TURN 媒体租约撤销及会话关闭双向断流通过", flush=True)

        # 实际等待标准分配到期，持续续两端媒体租约，另一个分配保持正常刷新。
        path = create()
        a, b = await connected(path)
        generation = 0

        def renew_expiry_session():
            nonlocal generation
            generation += 1
            renew(path, generation)

        expiry = await verify_allocation_expiry(a, b, renew_expiry_session)
        # 同一有效会话重新准入并分配，确认到期关闭的是旧分配。
        replacement = await allocated(issue(path, source))
        await release(replacement)
        h.request("DELETE", path + "/lease", token=target["token"])
        await retire(a, b)
        print("TURN 标准分配自然到期及同会话重新分配通过", flush=True)

        path = create()
        a, b = await connected(path)
        old_a, old_b = issue(path, source), issue(path, target)
        h.request("DELETE", f"/v0/devices/{target['id']}", token=owner, status=204)
        await stopped_pair(a, b)
        for old in (old_a, old_b):
            await denied(client(server, old))
        print("TURN 设备撤销双向断流通过", flush=True)
        return {"data_attribute_codec": True, "data_codec_payload_lengths": 1453, "empty_udp": True,
                "payload_boundaries": [0, 1, 3, 1452, 1453], "send_data_indications": True,
                "explicit_media_approval": True, "admission_60_seconds": True,
                "media_lease_revoke": True, "session_close": True, "allocation_expiry": expiry}
    finally:
        for transport, protocol in clients:
            await stop_refresh(protocol)
            transport.close()


def main():
    assert os.environ.get("GITHUB_ACTIONS") == "true" and os.environ.get("RUNNER_ENVIRONMENT") == "github-hosted"
    assert sys.platform == "linux" and os.environ.get("ONEXUS_ISOLATED_NET") == "1"
    root = Path(__file__).resolve().parents[1]
    with tempfile.TemporaryDirectory(prefix="onexus-turn-") as temp:
        def configure(h):
            value = json.loads(h.config.read_text())
            value["relay"] = {"enabled": True, "bind": "0.0.0.0:3478", "public_ip": "11.76.0.1", "min_port": 49152, "max_port": 49279, "bytes_per_second": 65536, "packets_per_second": 100}
            h.config.write_text(json.dumps(value), encoding="utf-8")
        h = Harness(root, Path(sys.argv[1]).resolve(), temp, before_start=configure)
        try:
            evidence = asyncio.run(check(h, ("11.76.0.1", 3478)))
            (root / "dist").mkdir(exist_ok=True)
            report = {"result": "passed", "client": "aioice 0.10.2", "turn": "0.17.3", "network": "isolated GitHub-hosted namespace",
                      "authentication": True, "allocation_permission_channel": True, "bidirectional_udp": True,
                      "rate_limit": True, "quota": True, "expiry_refresh": True, "http_revoke": True,
                      "device_revoke": True, "media_lease": True, **evidence}
            (root / "dist/relay-verification.json").write_text(json.dumps(report) + "\n", encoding="utf-8")
        finally:
            h.close()


if __name__ == "__main__":
    main()
