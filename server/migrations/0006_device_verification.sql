-- SPDX-License-Identifier: AGPL-3.0-only
DROP TRIGGER IF EXISTS d1_devices_INSERT;
DROP TRIGGER IF EXISTS d1_devices_UPDATE;
DROP TRIGGER IF EXISTS d1_devices_DELETE;
ALTER TABLE devices RENAME COLUMN device_code TO verification_code;
UPDATE devices SET verification_code=upper(hex(randomblob(5)));
ALTER TABLE devices DROP COLUMN pairing_hash;
ALTER TABLE sessions ADD COLUMN assisted INTEGER NOT NULL DEFAULT 0;
PRAGMA user_version=6;
