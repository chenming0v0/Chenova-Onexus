-- SPDX-License-Identifier: AGPL-3.0-only
-- 独立数据库；不要在旧 cf-edge 数据库中执行。
CREATE TABLE IF NOT EXISTS onexus_records (
    kind TEXT NOT NULL,
    id TEXT NOT NULL,
    body TEXT NOT NULL CHECK(json_valid(body)),
    PRIMARY KEY(kind, id)
);
CREATE TABLE IF NOT EXISTS onexus_head (
    singleton INTEGER PRIMARY KEY CHECK(singleton = 1),
    version INTEGER NOT NULL CHECK(version = 1),
    revision TEXT NOT NULL,
    changes TEXT NOT NULL CHECK(json_valid(changes))
);
INSERT OR IGNORE INTO onexus_head VALUES (1, 1, '', '[]');
-- 版本比较和全部记录变更属于同一条原子 UPDATE。
CREATE TRIGGER IF NOT EXISTS onexus_apply AFTER UPDATE OF revision ON onexus_head
BEGIN
    DELETE FROM onexus_records
    WHERE (kind, id) IN (
        SELECT json_extract(value, '$.kind'), json_extract(value, '$.id')
        FROM json_each(NEW.changes) WHERE json_type(value, '$.body') = 'null'
    );
    INSERT INTO onexus_records(kind, id, body)
    SELECT json_extract(value, '$.kind'), json_extract(value, '$.id'), json_extract(value, '$.body')
    FROM json_each(NEW.changes) WHERE json_type(value, '$.body') != 'null'
    ON CONFLICT(kind, id) DO UPDATE SET body = excluded.body;
END;
