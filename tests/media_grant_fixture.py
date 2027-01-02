# SPDX-License-Identifier: AGPL-3.0-only
"""共享媒体 API 场景的 SQLite 夹具，仅在真正 GitHub Actions 的隔离数据库使用。"""
from contextlib import closing
import os
from pathlib import Path
import re
import sqlite3
import sys
import time


def apply(action, sid=None):
    assert os.environ.get("CI") == "true" and os.environ.get("GITHUB_ACTIONS") == "true"
    path = Path(os.environ["ONEXUS_TEST_DB"])
    assert path.is_file()
    with closing(sqlite3.connect(path, timeout=15)) as db, db:
        if action == "rates":
            db.execute("DELETE FROM rate_limits")
            return
        assert sid and re.fullmatch(r"[0-9a-f]{32}", sid)
        if action == "admission":
            db.execute("UPDATE sessions SET admission_expires_at=0 WHERE session_id=?", (sid,))
        elif action == "expiry":
            db.execute("UPDATE sessions SET expires_at=? WHERE session_id=?", (int(time.time())-1, sid))
        elif action == "clean":
            assert db.execute("SELECT requested_grant,context_id,admission_secret,admission_expires_at FROM sessions WHERE session_id=?", (sid,)).fetchone() == ("media_session", None, None, None)
            assert db.execute("SELECT count(*) FROM candidates WHERE session_id=?", (sid,)).fetchone()[0] == 0
        else:
            raise AssertionError("未知媒体数据库夹具操作")


if __name__ == "__main__":
    apply(*sys.argv[1:])
