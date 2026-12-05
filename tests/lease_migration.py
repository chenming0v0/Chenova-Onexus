# SPDX-License-Identifier: AGPL-3.0-only
"""真实Rust启动从v3升级v4；旧媒体不会因部署获得新的授权期限。"""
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
        path = h.temp / "legacy-v3.sqlite3"
        now = int(time.time())
        owner = uuid.uuid4().hex
        source, target = [h.identity()[1] for _ in range(2)]
        token = "d1_" + b64(os.urandom(32))
        ids = [uuid.uuid4().hex for _ in range(3)]
        with closing(sqlite3.connect(path)) as db, db:
            for migration in sorted((root / "server/migrations").glob("*.sql"))[:3]:
                db.executescript(migration.read_text(encoding="utf-8"))
            db.execute("INSERT INTO accounts VALUES(?,?,?,?,1)", (owner, "lease_upgrade", "fixture", now))
            for device in (source, target):
                db.execute("INSERT INTO devices(device_id,account_id,public_key,display_name,platform,created_at,polling_until) VALUES(?,?,?,?,'windows',?,?)", (device["device_id"], owner, device["identity_key"]["public_key"], "升级租约验收", now, now+120))
            db.execute("INSERT INTO tokens VALUES(?,?,?,?)", (hashlib.sha256(token.encode()).hexdigest(), owner, source["device_id"], now+600))
            for sid, grant, state in zip(ids, ["diagnostic_echo", "media_session", "media_session"], ["accepted", "accepted", "pending"]):
                db.execute("INSERT INTO sessions(session_id,account_id,initiator,target,state,revision,created_at,expires_at,requested_grant) VALUES(?,?,?,?,?,2,?,?,?)", (sid, owner, source["device_id"], target["device_id"], state, now, now+120, grant))
                db.execute("INSERT INTO events(device_id,session_id,session_revision,event_type,created_at,expires_at,requested_grant) VALUES(?,?,2,'session_requested',?,?,?)", (source["device_id"], sid, now, now+300, grant))
            db.execute("INSERT INTO idempotency VALUES(?,?,?,?,?,?)", (source["device_id"], "retained", uuid.uuid4().hex, "retained", ids[1], now+600))
            saved.update(path=path, token=token, ids=ids, expiry=now+120,
                         sessions=db.execute("SELECT * FROM sessions ORDER BY session_id").fetchall(),
                         events=db.execute("SELECT * FROM events ORDER BY event_id").fetchall())
        config = json.loads(h.config.read_text(encoding="utf-8"))
        config["database"] = str(path)
        h.config.write_text(json.dumps(config), encoding="utf-8")

    with tempfile.TemporaryDirectory(prefix="onexus-lease-upgrade-") as temp:
        h = Harness(root, binaries, temp, before_start=prepare)
        try:
            with closing(sqlite3.connect(saved["path"])) as db:
                assert db.execute("PRAGMA user_version").fetchone()[0] == 10
                # 迁移保留旧授权和租约，并为历史会话写入 assisted=0。
                assert db.execute("SELECT * FROM sessions ORDER BY session_id").fetchall() == [r+(r[7] if r[4] == "accepted" else None, None, None, None, 0, 0, 0, None, None, None, None, None, 0) for r in saved["sessions"]]
                assert db.execute("SELECT * FROM events ORDER BY event_id").fetchall() == saved["events"]
                assert db.execute("SELECT body_hash FROM idempotency").fetchone()[0] == "retained"
            for sid, grant in zip(saved["ids"], ["diagnostic_echo", "media_session", "media_session"]):
                result = h.request("GET", f"/v0/sessions/{sid}", token=saved["token"])
                assert result["requested_grant"] == grant and result["expires_at"] == saved["expiry"]
                assert "media_lease" not in result
                h.request("PUT", f"/v0/sessions/{sid}/lease", {"expected_grant": "media_session", "lease_generation": 1}, saved["token"], status=409)
            h.stop()
            h.start()
            result = h.request("GET", f"/v0/sessions/{saved['ids'][1]}", token=saved["token"])
            assert result["expires_at"] == saved["expiry"] and "media_lease" not in result
            terminal = h.request("DELETE", f"/v0/sessions/{saved['ids'][1]}/lease", token=saved["token"])
            assert terminal["state"] == "closed" and "media_lease" not in terminal
        finally:
            h.close()
