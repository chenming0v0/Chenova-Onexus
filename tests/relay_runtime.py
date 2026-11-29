# SPDX-License-Identifier: AGPL-3.0-only
"""仅在GitHub托管Linux的隔离网络命名空间运行真实HTTPS + aioice TURN。"""
import asyncio
import json
import os
from pathlib import Path
import sys
import tempfile
import time
import uuid
from harness import Harness
from aioice import stun
from aioice.turn import TurnClientUdpProtocol


class Receiver(asyncio.DatagramProtocol):
    def __init__(self):
        self.queue = asyncio.Queue()

    def datagram_received(self, data, address):
        self.queue.put_nowait((data, address))


class TurnProbe(TurnClientUdpProtocol):
    # aioice负责协议解析；额外记录标准Data Indication以实际证明permission行为。
    def __init__(self, *args):
        super().__init__(*args)
        self.indications = Receiver()

    def datagram_received(self, data, address):
        try:
            message = stun.parse_message(data)
            if message.message_method == stun.Method.DATA and message.message_class == stun.Class.INDICATION:
                self.indications.datagram_received(message.attributes["DATA"], message.attributes["XOR-PEER-ADDRESS"])
        except ValueError:
            pass
        super().datagram_received(data, address)


async def client(server, credentials, allocate=True):
    transport, protocol = await asyncio.get_running_loop().create_datagram_endpoint(
        lambda: TurnProbe(server, credentials.get("username"), credentials.get("password"), 600, 500), remote_addr=server)
    protocol.receiver = Receiver()
    try:
        if allocate:
            await asyncio.wait_for(protocol.connect(), 5)
        return transport, protocol
    except BaseException:
        transport.close()
        raise


async def request(protocol, method, **attributes):
    message = stun.Message(message_method=method, message_class=stun.Class.REQUEST)
    message.attributes.update(attributes)
    return await asyncio.wait_for(protocol.request_with_retry(message), 3)


async def denied(awaitable):
    try:
        await awaitable
    except (stun.TransactionError, asyncio.TimeoutError):
        return
    raise AssertionError("标准TURN客户端操作本应被拒绝")


async def silent(receiver, seconds=.5):
    try:
        await asyncio.wait_for(receiver.queue.get(), seconds)
    except asyncio.TimeoutError:
        return
    raise AssertionError("已撤销、无权限或超限的UDP仍被转发")


async def check(h, server):
    h.clear_rates()
    owner = h.account("relay_owner")
    source, target, third = [h.enroll(owner) for _ in range(3)]
    h.clear_rates()
    h.lease(target)
    h.lease(source, False)
    clients = []

    def create(grant="media_session"):
        h.clear_rates()
        value = h.request("POST", "/v0/sessions", {"target_device_id": target["id"], "wire_version": "ornova/0.2", "requested_grant": grant}, source["token"], status=201, idem=uuid.uuid4().hex)
        return f"/v0/sessions/{value['session_id']}"

    def issue(path, device, status=200):
        return h.request("PUT", path + "/relay", {"expected_grant": "media_session"}, device["token"], status=status)

    def accept(path, grant="media_session"):
        return h.request("POST", path + "/accept", {"expected_revision": 1, "expected_grant": grant}, target["token"], idem=uuid.uuid4().hex)

    async def allocated(credentials):
        result = await client(server, credentials)
        clients.append(result)
        return result[1]

    async def connected(path):
        accept(path)
        a, b = await allocated(issue(path, source)), await allocated(issue(path, target))
        await request(a, stun.Method.CREATE_PERMISSION, **{"XOR-PEER-ADDRESS": b.relayed_address})
        await request(b, stun.Method.CREATE_PERMISSION, **{"XOR-PEER-ADDRESS": a.relayed_address})
        await a.send_data(b"bind-a", b.relayed_address)
        await b.send_data(b"reverse", a.relayed_address)
        assert (await asyncio.wait_for(a.receiver.queue.get(), 2))[0] == b"reverse"
        await a.send_data(b"forward", b.relayed_address)
        assert (await asyncio.wait_for(b.receiver.queue.get(), 2))[0] == b"forward"
        return a, b

    try:
        config = h.request("GET", "/v0/relay/config")
        assert config["enabled"] and config["allocation_lifetime_seconds"] == 600
        assert h.request("GET", "/v0/capabilities")["features"]["relay"]
        assert h.request("GET", "/v0/relay/registry")["verification"] == "unverified"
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
        # 未建立对端permission时，实际UDP不能到达该客户端。
        await a.send_data(b"no-permission", b.relayed_address)
        await silent(b.receiver)
        await silent(b.indications)
        await request(b, stun.Method.CREATE_PERMISSION, **{"XOR-PEER-ADDRESS": a.relayed_address})
        await a.send_data(b"with-permission", b.relayed_address)
        assert (await asyncio.wait_for(b.indications.queue.get(),2))[0] == b"with-permission"
        # aioice只向应用交付ChannelData；先建立B到A的channel再双向验收。
        await b.send_data(b"reverse", a.relayed_address)
        assert (await asyncio.wait_for(a.receiver.queue.get(), 2))[0] == b"reverse"
        await a.send_data(b"forward", b.relayed_address)
        assert (await asyncio.wait_for(b.receiver.queue.get(), 2))[0] == b"forward"
        for peer in [("127.0.0.1",9999),("10.0.0.1",9999),("169.254.169.254",80),("11.76.0.1",3478)]:
            await denied(request(a, stun.Method.CREATE_PERMISSION, **{"XOR-PEER-ADDRESS":peer}))
        # 同凭据多socket仍执行实际分配配额，第三个不能突破设备上限。
        extra = await allocated(credentials)
        await denied(client(server,credentials))
        await extra.delete()
        await asyncio.sleep(.1)
        # Refresh=1由标准协议到期回收，不能把HTTP凭据寿命误当分配计时器。
        refreshed = await request(a,stun.Method.REFRESH,**{"LIFETIME":1})
        assert refreshed[0].attributes["LIFETIME"] == 1
        await asyncio.sleep(1.2)
        await denied(request(a,stun.Method.CREATE_PERMISSION,**{"XOR-PEER-ADDRESS":b.relayed_address}))
        a = await allocated(credentials)
        await a.send_data(b"new-allocation",b.relayed_address)
        await b.send_data(b"new-channel",a.relayed_address)
        await asyncio.wait_for(a.receiver.queue.get(),2)
        await a.send_data(b"ready",b.relayed_address)
        # 前一个new-allocation已经有B的IP permission，清空已发送队列。
        await asyncio.sleep(.1)
        while not b.receiver.queue.empty(): b.receiver.queue.get_nowait()
        # 真实UDP流量超过配置的每秒65536字节、100包容量，确认发生限速丢包。
        start = time.monotonic()
        for _ in range(600): await a.send_data(b"x"*1000,b.relayed_address)
        await asyncio.sleep(.2)
        received = 0
        while not b.receiver.queue.empty():
            received += len(b.receiver.queue.get_nowait()[0])
        assert 0 < received < 600000
        assert received <= 65536 * (time.monotonic()-start+1.2)
        h.clear_rates()
        h.request("DELETE",path+"/relay",token=source["token"])
        await a.send_data(b"revoked",b.relayed_address)
        await silent(b.receiver)
        await denied(client(server,credentials))
        h.request("DELETE",path+"/relay",token=source["token"])
        h.request("DELETE",path+"/lease",token=target["token"])
        issue(path,source,409)
        # 新会话由真实API批准，双方续租不改中继用户名或固定协调窗口。
        path = create()
        a,b = await connected(path)
        original = issue(path,source)
        sid = path.rsplit("/",1)[1]
        h.fixture("UPDATE sessions SET coordination_expires_at=0,admission_expires_at=0 WHERE session_id=?",(sid,))
        for d in (source,target):
            h.request("PUT",path+"/lease",{"expected_grant":"media_session","lease_generation":1},d["token"])
        assert issue(path,source)["username"] == original["username"]
        # 准入窗口过后旧分配仍能标准Refresh，新分配必须先从HTTPS续发准入。
        # 真实等待而不替换服务器时钟，期间按69合同续租两端。
        await asyncio.sleep(31)
        for d in (source,target):
            h.request("PUT",path+"/lease",{"expected_grant":"media_session","lease_generation":2},d["token"])
        await asyncio.sleep(31)
        await denied(client(server,original))
        await request(a,stun.Method.REFRESH,**{"LIFETIME":600})
        assert issue(path,source)["username"] == original["username"]
        extra=await allocated(issue(path,source))
        await extra.delete()
        await a.send_data(b"lease-renewed",b.relayed_address)
        assert (await asyncio.wait_for(b.receiver.queue.get(),2))[0] == b"lease-renewed"
        # 单端授权到期且无后续HTTP请求时，后台核对和每包期限也必须断流。
        h.fixture("UPDATE sessions SET expires_at=?,target_lease_expires_at=? WHERE session_id=?",(int(time.time())-1,int(time.time())-1,sid))
        await asyncio.sleep(2.2)
        await a.send_data(b"expired",b.relayed_address)
        await silent(b.receiver)
        issue(path,source,410)
        h.clear_rates()
        h.lease(target)
        path = create()
        a,b = await connected(path)
        old = issue(path,source)
        h.request("DELETE",f"/v0/devices/{target['id']}",token=owner,status=204)
        await a.send_data(b"device-revoked",b.relayed_address)
        await silent(b.receiver)
        await denied(client(server,old))
    finally:
        for transport,protocol in clients:
            if protocol.refresh_task: protocol.refresh_task.cancel()
            transport.close()


def main():
    assert os.environ.get("GITHUB_ACTIONS") == "true" and os.environ.get("RUNNER_ENVIRONMENT") == "github-hosted"
    assert sys.platform == "linux" and os.environ.get("ONEXUS_ISOLATED_NET") == "1"
    root = Path(__file__).resolve().parents[1]
    with tempfile.TemporaryDirectory(prefix="onexus-turn-") as temp:
        def configure(h):
            value = json.loads(h.config.read_text())
            value["relay"] = {"enabled":True,"bind":"0.0.0.0:3478","public_ip":"11.76.0.1","min_port":49152,"max_port":49279,"bytes_per_second":65536,"packets_per_second":100}
            h.config.write_text(json.dumps(value),encoding="utf-8")
        h = Harness(root,Path(sys.argv[1]).resolve(),temp,before_start=configure)
        try:
            asyncio.run(check(h,("11.76.0.1",3478)))
            (root/"dist").mkdir(exist_ok=True)
            (root/"dist/relay-verification.json").write_text(json.dumps({"result":"passed","client":"aioice 0.10.2","turn":"0.17.3","network":"isolated GitHub-hosted namespace","authentication":True,"allocation_permission_channel":True,"bidirectional_udp":True,"rate_limit":True,"quota":True,"expiry_refresh":True,"http_revoke":True,"device_revoke":True,"media_lease":True})+"\n")
        finally: h.close()


if __name__ == "__main__": main()
