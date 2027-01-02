# SPDX-License-Identifier: AGPL-3.0-only
"""媒体续租共享场景的时钟夹具，仅限GitHub Actions隔离数据库。"""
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
    now = int(time.time())
    with closing(sqlite3.connect(path, timeout=15)) as db, db:
        if action == "rates":
            db.execute("DELETE FROM rate_limits")
            return
        assert sid and re.fullmatch(r"[0-9a-f]{32}", sid)
        if action == "age":
            db.execute("UPDATE sessions SET coordination_expires_at=?,admission_expires_at=?,initiator_lease_expires_at=?,target_lease_expires_at=?,expires_at=? WHERE session_id=?", (now-1, now-1, now+30, now+30, now+30, sid))
        elif action == "cap":
            db.execute("UPDATE sessions SET media_lease_max_expires_at=?,initiator_lease_expires_at=?,target_lease_expires_at=?,expires_at=? WHERE session_id=?", (now+20, now+20, now+20, now+20, sid))
        elif action == "stalled":
            db.execute("UPDATE sessions SET target_lease_expires_at=?,expires_at=? WHERE session_id=?", (now-1, now-1, sid))
        elif action == "expiry":
            db.execute("UPDATE sessions SET expires_at=?,media_lease_max_expires_at=? WHERE session_id=?", (now-1, now-1, sid))
        elif action == "credential":
            db.execute("UPDATE tokens SET expires_at=0 WHERE device_id=(SELECT target FROM sessions WHERE session_id=?)", (sid,))
        elif action == "clean":
            assert db.execute("SELECT state,context_id,admission_secret,admission_expires_at FROM sessions WHERE session_id=?", (sid,)).fetchone() == ("closed", None, None, None)
            assert db.execute("SELECT count(*) FROM candidates WHERE session_id=?", (sid,)).fetchone()[0] == 0
        else:
            raise AssertionError("未知租约数据库夹具操作")


if __name__ == "__main__":
    apply(*sys.argv[1:])
