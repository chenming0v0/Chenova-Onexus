# SPDX-License-Identifier: AGPL-3.0-only
"""两个独立 HTTPS 实例、不同主账号和只在 A 注册的线路账号。"""
import asyncio
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import tempfile
import time
import uuid

from harness import Harness, b64, port


def configure_relay(h):
    config = json.loads(h.config.read_text())
    udp = port(udp=True)
    while 43000 <= udp <= 43063:
        udp = port(udp=True)
    config["relay"] = dict(enabled=True, bind=f"127.0.0.1:{udp}", public_ip="11.76.0.1",
                           min_port=43000, max_port=43063, bytes_per_second=1000000, packets_per_second=2000)
    h.config.write_text(json.dumps(config), encoding="utf-8")


def redeem(line, route, session, device):
    path = f"/v0/sponsored_routes/{route}"
    challenge = line.request("POST", path + "/challenge", {"device_id": device["id"]})
    nonce = challenge["nonce"]
    assert challenge["route_id"] == route and challenge["session_id"] == session["session_id"]
    assert challenge["sponsor"] == session["initiator"]["device_id"]
    assert challenge["guest"] == session["target"]["device_id"]
    msg = "\0".join(("ornova/sponsored-turn/v1", line.origin, route, session["session_id"], device["id"], nonce))
    body = {"device_id": device["id"], "nonce": nonce, "proof": b64(device["identity"][0].sign(msg.encode()))}
    result = line.request("POST", path + "/credentials", body)
    line.request("POST", path + "/credentials", body, status=409)
    return result["credentials"]


async def transfer_and_close(line, server, creds, close):
    from relay_runtime import client
    from relay_data_cases import stopped_pair, verify_data_paths
    from relay_probe import stop_refresh
    clients = []
    try:
        for credential in creds:
            clients.append(await client(server, credential))
        a, b = [item[1] for item in clients]
        await verify_data_paths(a, b)
        close()
        await stopped_pair(a, b)
    finally:
        for transport, protocol in clients:
            await stop_refresh(protocol)
            transport.close()


def check(main, source, target, target_name):
    with tempfile.TemporaryDirectory(prefix="onexus-line-") as temp:
        line = Harness(main.root, main.server.parent, temp, before_start=configure_relay)
        try:
            line_source = line.enroll(line.account("route_owner"), source["identity"])
            audience = line.request("GET", "/v0/capabilities")["server_instance_id"]
            def invite():
                main.clear_rates()
                main.lease(target)
                code = main.request("POST", f"/v0/devices/{target['id']}/assist_code", {}, target["token"])
                return dict(target_username=target_name, target_device_code=code["verification_code"],
                            requested_grant="media_session", wire_version="ornova/0.2")
            session = main.request("POST", "/v0/sessions", {**invite(), "route_kind": "sponsored", "route_audience": audience},
                                   source["token"], status=201, idem=uuid.uuid4().hex)
            permit = {"permit": session["route_permit"]}
            routes = "/v0/sponsored_routes"
            path = f"/v0/sessions/{session['session_id']}"
            line.request("POST", routes, permit, target["token"], status=401)
            edited = {**permit["permit"], "claims": {**permit["permit"]["claims"], "expires_at": 1}}
            line.request("POST", routes, {"permit": edited}, line_source["token"], status=403)
            issued = line.request("POST", routes, permit, line_source["token"])
            assert line.request("POST", routes, permit, line_source["token"]) == issued
            route = issued["route_id"]
            line_path = f"{routes}/{route}"
            offer = {"origin": line.origin, "route_id": route, "fingerprint": line.pin}
            main.request("PUT", path + "/route", offer, target["token"], status=403)
            main.request("PUT", path + "/route", offer, source["token"])
            assert main.request("GET", path, token=target["token"])["route_offer"] == offer
            with ThreadPoolExecutor(max_workers=2) as pool:
                replies = list(pool.map(lambda d: main.request("POST", path + "/fallback", {}, d["token"]), (source, target)))
            assert replies[0]["admission"] == replies[1]["admission"] != session["admission"]
            assert all(r["route_relay"] for r in replies)
            for d in (source, target):
                renewed = main.request("PUT", path + "/lease", {"expected_grant": "media_session", "lease_generation": 1}, d["token"])
            line.request("PUT", line_path, {"permit": renewed["route_permit"]}, line_source["token"])
            creds = [redeem(line, route, session, d) for d in (source, target)]
            assert creds[0]["username"] != creds[1]["username"] and all(c["session_expires_at"] == renewed["expires_at"] for c in creds)
            server = ("127.0.0.1", int(json.loads(line.config.read_text())["relay"]["bind"].rsplit(":", 1)[1]))
            def close():
                assert not line.request("DELETE", line_path, token=line_source["token"])["active"]
            asyncio.run(transfer_and_close(line, server, creds, close))
            line.request("POST", line_path + "/challenge", {"device_id": target["id"]}, status=404)
            line.request("POST", routes, permit, line_source["token"], status=409)
            assert line.fixture("SELECT count(*) FROM devices") == [(1,)]
            assert main.request("DELETE", path + "/lease", token=target["token"])["state"] == "closed"
            expired = invite()
            main.fixture("UPDATE assist_codes SET expires_at=? WHERE device_id=?", (int(time.time())-1, target["id"]))
            main.request("POST", "/v0/sessions", expired, source["token"], status=401, idem=uuid.uuid4().hex)
            main.covered.update(line.covered)
        finally:
            line.close()
