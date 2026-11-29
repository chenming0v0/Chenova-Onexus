-- SPDX-License-Identifier: AGPL-3.0-only
-- 保留账号、设备、凭据、挑战和幂等记录，终止旧协议的短时协调窗口。
UPDATE devices SET mailbox_floor=max(mailbox_floor,coalesce((SELECT max(event_id) FROM events WHERE device_id=devices.device_id),0));
DELETE FROM events;
DELETE FROM candidates;
DELETE FROM sessions;
ALTER TABLE candidates ADD COLUMN transport_identity_json TEXT NOT NULL DEFAULT '{}';
CREATE INDEX sessions_account ON sessions(account_id);
PRAGMA user_version=2;
