# SPDX-License-Identifier: AGPL-3.0-only
"""云端 TURN 探针；鉴权、事务和报文编解码均使用固定 aioice。"""
import asyncio
from unittest.mock import patch

from aioice import stun
from aioice.turn import TurnClientUdpProtocol


# aioice 0.10.2 未登记 RFC 8656 §18.4 的 DATA；复用其原生字节编解码器。
# 只扩展测试进程属性表，不替换 parse_message、TURN 事务或密码实现。
DATA_ATTRIBUTE = (0x0013, "DATA", stun.pack_bytes, stun.unpack_bytes)
stun.ATTRIBUTES_BY_TYPE[DATA_ATTRIBUTE[0]] = DATA_ATTRIBUTE
stun.ATTRIBUTES_BY_NAME[DATA_ATTRIBUTE[1]] = DATA_ATTRIBUTE


class Receiver(asyncio.DatagramProtocol):
    def __init__(self):
        self.queue = asyncio.Queue()

    def datagram_received(self, data, address):
        self.queue.put_nowait((data, address))


class TurnProbe(TurnClientUdpProtocol):
    def __init__(self, *args):
        super().__init__(*args)
        self.indications = Receiver()

    def datagram_received(self, data, address):
        try:
            message = stun.parse_message(data)
        except ValueError:
            message = None
        if message is not None and message.message_method == stun.Method.DATA and message.message_class == stun.Class.INDICATION:
            # 本测试只期待 UDP 数据；缺失属性不能被当成合法空负载。
            missing = {"DATA", "XOR-PEER-ADDRESS"} - message.attributes.keys()
            if missing:
                self.indications.queue.put_nowait(AssertionError(
                    f"Data Indication 缺少 {sorted(missing)}；实际报文={data.hex()}"))
            else:
                self.indications.datagram_received(message.attributes["DATA"], message.attributes["XOR-PEER-ADDRESS"])
        super().datagram_received(data, address)


async def receive(receiver, seconds=2):
    value = await asyncio.wait_for(receiver.queue.get(), seconds)
    if isinstance(value, Exception):
        raise value
    return value


async def silent(receiver, seconds=.5):
    try:
        await receive(receiver, seconds)
    except asyncio.TimeoutError:
        return
    raise AssertionError("已撤销、无权限或超限的 UDP 仍被转发")


async def request(protocol, method, **attributes):
    message = stun.Message(message_method=method, message_class=stun.Class.REQUEST)
    message.attributes.update(attributes)
    return await asyncio.wait_for(protocol.request_with_retry(message), 3)


async def denied(awaitable):
    try:
        await awaitable
    except (stun.TransactionError, asyncio.TimeoutError):
        return
    raise AssertionError("标准 TURN 客户端操作本应被拒绝")


async def stop_refresh(protocol):
    if protocol.refresh_task:
        protocol.refresh_task.cancel()
        await asyncio.gather(protocol.refresh_task, return_exceptions=True)
        protocol.refresh_task = None


def send_indication(protocol, payload, peer):
    message = stun.Message(message_method=stun.Method.SEND, message_class=stun.Class.INDICATION)
    message.attributes.update({"XOR-PEER-ADDRESS": peer, "DATA": payload})
    protocol.send_stun(message, protocol.server)


def verify_data_codec():
    # 固定网络字节独立于 aioice 序列化，覆盖非四字节对齐、二进制及零长度 DATA。
    peer = ("11.76.0.1", 50000)
    nonempty = bytes.fromhex(
        "001700182112a442000000000000000000000000"
        "001200080001e2422a5ea4430013000500ff414243000000")
    empty = bytes.fromhex(
        "001700102112a442000000000000000000000000"
        "001200080001e2422a5ea44300130000")
    missing_data = bytes.fromhex(
        "0017000c2112a442000000000000000000000000"
        "001200080001e2422a5ea443")
    missing_peer = bytes.fromhex("001700042112a44200000000000000000000000000130000")
    with patch.dict(stun.ATTRIBUTES_BY_TYPE):
        del stun.ATTRIBUTES_BY_TYPE[0x0013]
        assert "DATA" not in stun.parse_message(nonempty).attributes, "未复现固定 aioice 的属性忽略行为"
    # 穷举 1452 字节 QUIC UDP 包范围内的属性长度，覆盖 STUN 四字节填充和空 DATA。
    for size in range(1453):
        payload = bytes((index * 73 + size) & 0xFF for index in range(size))
        message = stun.Message(message_method=stun.Method.DATA, message_class=stun.Class.INDICATION)
        message.attributes.update({"XOR-PEER-ADDRESS": peer, "DATA": payload})
        wire = bytes(message)
        parsed = stun.parse_message(wire)
        assert parsed.attributes == {"XOR-PEER-ADDRESS": peer, "DATA": payload}
        assert bytes(parsed) == wire
    probe = TurnProbe(("11.76.0.1", 3478), None, None, 600, 500)
    for wire, payload in ((nonempty, b"\x00\xffABC"), (empty, b"")):
        parsed = stun.parse_message(wire)
        assert parsed.attributes == {"XOR-PEER-ADDRESS": peer, "DATA": payload}
        assert bytes(parsed) == wire
        probe.datagram_received(wire, probe.server)
        assert probe.indications.queue.get_nowait() == (payload, peer)
    for wire in (missing_data, missing_peer):
        probe.datagram_received(wire, probe.server)
        assert isinstance(probe.indications.queue.get_nowait(), AssertionError)
    print("TURN DATA 回归通过：固定报文、空/非空、缺失属性及负载长度 0..1452", flush=True)
