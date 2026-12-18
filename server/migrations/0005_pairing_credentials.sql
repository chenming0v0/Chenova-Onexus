-- SPDX-License-Identifier: AGPL-3.0-only
ALTER TABLE devices ADD COLUMN device_code TEXT;
ALTER TABLE devices ADD COLUMN pairing_hash TEXT;
UPDATE devices SET device_code=upper(hex(randomblob(5))) WHERE device_code IS NULL;
CREATE UNIQUE INDEX devices_device_code ON devices(device_code);
PRAGMA user_version=5;
