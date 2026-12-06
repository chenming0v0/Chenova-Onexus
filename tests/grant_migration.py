# SPDX-License-Identifier: AGPL-3.0-only
"""真实 Rust 服务启动时把 v2 SQLite 升为当前schema，并通过 HTTPS 验证旧授权。"""
from contextlib import closing
import hashlib
import json
import os
import sqlite3
import tempfile
import time
import uuid
from harness import Harness, b64


def check(root, binaries):
    assert os.environ.get("CI") == "true" and os.environ.get("GITHUB_ACTIONS") == "true"
    saved = {}

    def prepare(h):
        path = h.temp / "legacy-v2.sqlite3"
        now = int(time.time())
        owner, pending, accepted, idem = [uuid.uuid4().hex for _ in range(4)]
        source, target = [h.identity()[1] for _ in range(2)]
        token = "d1_" + b64(os.urandom(32))
        context, secret = uuid.uuid4().hex, b64(os.urandom(32))
        body = {"target_device_id": target["device_id"], "wire_version": "ornova/0.2", "requested_grant": "diagnostic_echo"}
        digest = hashlib.sha256(json.dumps(body, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
        with closing(sqlite3.connect(path)) as db, db:
            db.execute("PRAGMA foreign_keys=ON")
            for name in ("0001_init.sql", "0002_transport_identity.sql"):
                db.executescript((root / "server/migrations" / name).read_text(encoding="utf-8"))
            db.execute("INSERT INTO accounts VALUES(?,?,?,?,1)", (owner, "legacy_account", "fixture", now))
            for device in (source, target):
                db.execute("INSERT INTO devices(device_id,account_id,public_key,display_name,platform,created_at,lease_expires_at,listening_until,polling_until) VALUES(?,?,?,?,'windows',?,?,?,?)",
                           (device["device_id"], owner, device["identity_key"]["public_key"], "升级验收设备", now, now+90, now+120, now+120))
            db.execute("INSERT INTO tokens VALUES(?,?,?,?)", (hashlib.sha256(token.encode()).hexdigest(), owner, source["device_id"], now+600))
            for sid, state in ((pending, "pending"), (accepted, "accepted")):
                db.execute("INSERT INTO sessions(session_id,account_id,initiator,target,state,revision,created_at,expires_at,context_id,admission_secret,admission_expires_at) VALUES(?,?,?,?,?,1,?,?,?,?,?)",
                           (sid, owner, source["device_id"], target["device_id"], state, now, now+120,
                            context if state == "accepted" else None, secret if state == "accepted" else None, now+60 if state == "accepted" else None))
                db.execute("INSERT INTO events(device_id,session_id,session_revision,event_type,created_at,expires_at) VALUES(?,?,1,'session_requested',?,?)", (source["device_id"], sid, now, now+300))
            candidate = {"kind": "host", "transport": "udp", "address": "192.0.2.10", "port": 40000, "expires_at": now+55}
            transport = h.transport_identity({"id": source["device_id"]})
            db.execute("INSERT INTO candidates VALUES(?,?,?,?,?,?,?)", (accepted, source["device_id"], 1, "retained", json.dumps([candidate]), 1, json.dumps(transport)))
            db.execute("INSERT INTO idempotency VALUES(?,'POST /v0/sessions',?,?,?,?)", (source["device_id"], idem, digest, pending, now+600))
            assert db.execute("PRAGMA user_version").fetchone()[0] == 2
            saved.update(path=path, token=token, pending=pending, accepted=accepted, idem=idem, body=body,
                         admission={"context_id": context, "admission_secret": secret, "expires_at": now+60},
                         candidate_set={"device_id": source["device_id"], "candidate_generation": 1, "candidates": [candidate], "transport_identity": transport},
                         sessions=db.execute("SELECT * FROM sessions ORDER BY session_id").fetchall(),
                         events=db.execute("SELECT * FROM events ORDER BY event_id").fetchall())
        config = json.loads(h.config.read_text(encoding="utf-8"))
        config["database"] = str(path)
        h.config.write_text(json.dumps(config), encoding="utf-8")

    with tempfile.TemporaryDirectory(prefix="onexus-grant-upgrade-") as temp:
        h = Harness(root, binaries, temp, before_start=prepare)
        try:
            with closing(sqlite3.connect(saved["path"])) as db:
                assert db.execute("PRAGMA user_version").fetchone()[0] == 10
                # 迁移保留旧授权和租约，并为历史会话写入 assisted=0。
                assert db.execute("SELECT * FROM sessions ORDER BY session_id").fetchall() == [r+("diagnostic_echo", r[7] if r[4] == "accepted" else None, None, None, None, 0, 0, 0, None, None, None, None, None, 0) for r in saved["sessions"]]
                assert db.execute("SELECT * FROM events ORDER BY event_id").fetchall() == [r+("diagnostic_echo",) for r in saved["events"]]
            for sid in (saved["pending"], saved["accepted"]):
                value = h.request("GET", f"/v0/sessions/{sid}", token=saved["token"])
                assert value["requested_grant"] == "diagnostic_echo"
                if sid == saved["accepted"]:
                    assert value["admission"] == saved["admission"]
                    assert value["candidate_sets"] == [saved["candidate_set"]]
            retry = h.request("POST", "/v0/sessions", saved["body"], saved["token"], status=201, idem=saved["idem"])
            assert retry["session_id"] == saved["pending"] and retry["requested_grant"] == "diagnostic_echo"
            mail = h.request("GET", "/v0/mailbox", token=saved["token"])
            assert [e["event_id"] for e in mail["items"]] == [str(e[0]) for e in saved["events"]]
            assert all(e["requested_grant"] == "diagnostic_echo" for e in mail["items"])
            with closing(sqlite3.connect(saved["path"])) as db, db:
                for sid in (saved["pending"], saved["accepted"]):
                    try:
                        db.execute("UPDATE sessions SET requested_grant='media_session' WHERE session_id=?", (sid,))
                    except sqlite3.IntegrityError as error:
                        assert "STATE_CONFLICT" in str(error)
                    else:
                        raise AssertionError("旧诊断会话被数据库提权")
                for grant in (None, "unknown"):
                    try:
                        db.execute("INSERT INTO sessions(session_id,account_id,initiator,target,state,revision,created_at,expires_at,requested_grant) SELECT ?,account_id,initiator,target,'pending',1,created_at,expires_at,? FROM sessions WHERE session_id=?", (uuid.uuid4().hex, grant, saved["pending"]))
                    except sqlite3.IntegrityError:
                        pass
                    else:
                        raise AssertionError("数据库接受非法权限")
            h.stop()
            h.start()
            again = h.request("GET", f"/v0/sessions/{saved['accepted']}", token=saved["token"])
            assert again["admission"] == saved["admission"] and again["requested_grant"] == "diagnostic_echo"
        finally:
            h.close()
