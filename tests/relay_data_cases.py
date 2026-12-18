# SPDX-License-Identifier: AGPL-3.0-only
"""真实 UDP 的 permission、Indication、ChannelData 与负载边界验收。"""
import asyncio
from aioice import stun
from relay_probe import receive, request, send_indication, silent


async def round_trip(a, b, payload=b"forward"):
    await a.send_data(payload, b.relayed_address)
    assert await receive(b.receiver) == (payload, a.relayed_address)
    await b.send_data(payload, a.relayed_address)
    assert await receive(a.receiver) == (payload, b.relayed_address)


async def stopped_pair(a, b):
    # 两端已有 channel；直接发包验证数据面，不让新的 ChannelBind 失败替代断流证据。
    assert b.relayed_address in a.peer_to_channel
    assert a.relayed_address in b.peer_to_channel
    await a.send_data(b"revoked-forward", b.relayed_address)
    await b.send_data(b"revoked-reverse", a.relayed_address)
    for receiver in (a.receiver, b.receiver, a.indications, b.indications):
        await silent(receiver)


async def verify_data_paths(a, b):
    # A 发包会绑定自己的 channel，但 B 仍没有 permission，空包也必须丢弃。
    for payload in (b"no-permission", b""):
        await a.send_data(payload, b.relayed_address)
        await silent(b.receiver)
        await silent(b.indications)
    await request(b, stun.Method.CREATE_PERMISSION, **{"XOR-PEER-ADDRESS": a.relayed_address})
    payloads = (b"with-permission", b"", b"\x00", b"abc", bytes(range(256)) * 5 + bytes(range(172)))
    for payload in payloads:
        await a.send_data(payload, b.relayed_address)
        assert await receive(b.indications) == (payload, a.relayed_address)
        send_indication(a, payload, b.relayed_address)
        assert await receive(b.indications) == (payload, a.relayed_address)
    # 正常方向有 permission；真正缺少必要属性的 Send 仍须被服务端丢弃。
    for attributes in ({"XOR-PEER-ADDRESS": b.relayed_address}, {"DATA": b"missing-peer"}):
        message = stun.Message(message_method=stun.Method.SEND, message_class=stun.Class.INDICATION)
        message.attributes.update(attributes)
        a.send_stun(message, a.server)
        await silent(b.indications)
        await silent(b.receiver)
    await a.send_data(b"x" * 1453, b.relayed_address)
    send_indication(a, b"x" * 1453, b.relayed_address)
    await silent(b.indications)
    await silent(b.receiver)
    # 建立 B 的反向 channel 后，双向数据均由 aioice 自带 ChannelData 路径交付。
    await b.send_data(b"reverse", a.relayed_address)
    assert await receive(a.receiver) == (b"reverse", b.relayed_address)
    for payload in payloads:
        await round_trip(a, b, payload)
    await a.send_data(b"x" * 1453, b.relayed_address)
    await b.send_data(b"x" * 1453, a.relayed_address)
    await silent(a.receiver)
    await silent(b.receiver)
    await round_trip(a, b, b"after-boundary")
    print("TURN 真实 UDP 通过：permission、Send/Data、双向 ChannelData、0/1/3/1452/1453 字节", flush=True)


async def verify_rate_limit(a, b):
    # 用独立的正向探测建立基线，避免历史队列和令牌耗尽伪装成撤销成功。
    await asyncio.sleep(1.1)
    await round_trip(a, b, b"before-rate-limit")
    loop = asyncio.get_running_loop()
    start = loop.time()
    for _ in range(600):
        await a.send_data(b"x" * 1000, b.relayed_address)
    await asyncio.sleep(.2)
    received = 0
    while not b.receiver.queue.empty():
        data, address = await receive(b.receiver)
        assert data == b"x" * 1000 and address == a.relayed_address
        received += len(data)
    assert 0 < received < 600000
    assert received <= 65536 * (loop.time() - start + 1.2)
    await asyncio.sleep(1.1)
    await round_trip(a, b, b"after-rate-limit")
