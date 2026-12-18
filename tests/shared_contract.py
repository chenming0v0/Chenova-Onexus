# SPDX-License-Identifier: AGPL-3.0-only
"""独立 HTTPS 实例运行同一 JS 场景；仅提供数据库保留期测试适配。"""
import json
import os
from pathlib import Path
import sqlite3
from contextlib import closing
import subprocess
import sys
import tempfile
import time


def check(root, binaries, scenario="shared"):
    from harness import Harness
    with tempfile.TemporaryDirectory(prefix="onexus-shared-") as temp:
        h = Harness(root, binaries, temp)
        try:
            environment = dict(os.environ, ONEXUS_BASE_URL=h.origin, ONEXUS_TEST_SCENARIO=scenario,
                               NODE_EXTRA_CA_CERTS=str(h.cert),
                               ONEXUS_TEST_DB=str(h.data / "onexus.sqlite3"),
                               ONEXUS_TEST_PYTHON=sys.executable)
            result = subprocess.run(["node", str(root / "tests/scenarios/smoke.mjs")], env=environment,
                                    check=True, timeout=120, stdout=subprocess.PIPE)
            for method, path, status, value in json.loads(result.stdout):
                if value is not None:
                    h.validate_response(h.operation(method, path), status, value)
        finally:
            h.close()


def purge(ids):
    assert os.environ.get("CI") == "true", "数据库夹具仅允许 CI"
    path = Path(os.environ["ONEXUS_TEST_DB"])
    assert path.is_file() and ids
    now = int(time.time())
    with closing(sqlite3.connect(path, timeout=15)) as db, db:
        db.execute("PRAGMA foreign_keys=ON")
        for sid in ids:
            assert len(sid) == 32 and all(c in "0123456789abcdef" for c in sid)
            db.execute("UPDATE sessions SET terminal_at=?,expires_at=? WHERE session_id=?", (now-301, now-301, sid))
            # 与服务维护使用相同保留边界；下一条真实 HTTP 请求再次执行维护。
            db.execute("DELETE FROM sessions WHERE session_id=? AND terminal_at<=?", (sid, now-300))
            assert db.execute("SELECT count(*) FROM idempotency WHERE session_id=? AND expires_at>?", (sid, now)).fetchone()[0] > 0
            assert db.execute("SELECT count(*) FROM sessions WHERE session_id=?", (sid,)).fetchone()[0] == 0


if __name__ == "__main__":
    assert sys.argv[1] == "--purge"
    purge(json.loads(sys.argv[2]))
