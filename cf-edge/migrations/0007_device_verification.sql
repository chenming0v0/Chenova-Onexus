-- SPDX-License-Identifier: AGPL-3.0-only
ALTER TABLE devices RENAME COLUMN device_code TO verification_code;
UPDATE devices SET verification_code=upper(hex(randomblob(5)));
ALTER TABLE devices DROP COLUMN pairing_hash;
ALTER TABLE sessions ADD COLUMN assisted INTEGER NOT NULL DEFAULT 0;
ALTER TABLE devices DROP COLUMN pairing_salt;
