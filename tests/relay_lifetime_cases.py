# SPDX-License-Identifier: AGPL-3.0-only
"""固定 TURN 0.17.3 的真实计时；此模块只由 GitHub 网络验收调用。"""
import asyncio
from aioice import stun
from relay_data_cases import round_trip, stopped_pair
from relay_probe import denied, request, stop_refresh


async def verify_allocation_expiry(a, b, renew_media):
    # 停止 A 的 TURN 自动 Refresh；B 保持正常刷新，双方媒体租约由 HTTPS 独立续期。
    await stop_refresh(a)
    response, _ = await request(a, stun.Method.REFRESH, **{"LIFETIME": 1})
    lifetime = response.attributes["LIFETIME"]
    assert lifetime == 600, "固定 turn 0.17.3 将非零 Refresh 夹到 DEFAULT_LIFETIME=600 秒"
    loop = asyncio.get_running_loop()
    started = loop.time()
    deadline = started + lifetime + 2
    await asyncio.sleep(1.2)
    await round_trip(a, b, b"refresh-minimum-still-live")
    while loop.time() < deadline:
        await asyncio.sleep(min(30, deadline - loop.time()))
        renew_media()
        if loop.time() < started + lifetime - 5:
            # Permission 仅有 300 秒；独立刷新它，不延长 A 的 allocation。
            await request(a, stun.Method.CREATE_PERMISSION, **{"XOR-PEER-ADDRESS": b.relayed_address})
            await request(b, stun.Method.CREATE_PERMISSION, **{"XOR-PEER-ADDRESS": a.relayed_address})
            await round_trip(a, b, b"allocation-still-live")
        print(f"TURN 自然到期验收：已等待 {int(loop.time() - started)} / {lifetime} 秒，双方媒体授权有效", flush=True)
    await stopped_pair(a, b)
    await denied(request(a, stun.Method.CREATE_PERMISSION, **{"XOR-PEER-ADDRESS": b.relayed_address}))
    response, _ = await request(b, stun.Method.REFRESH, **{"LIFETIME": 600})
    assert response.attributes["LIFETIME"] == 600
    return {"requested_lifetime_seconds": 1, "granted_lifetime_seconds": lifetime,
            "elapsed_seconds": round(loop.time() - started, 3), "media_renewed_via_https": True,
            "expired_allocation_bidirectional_drop": True, "peer_allocation_refresh": True}
