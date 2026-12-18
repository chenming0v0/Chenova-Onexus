-- SPDX-License-Identifier: AGPL-3.0-only
ALTER TABLE devices ADD COLUMN assist_id TEXT;
CREATE UNIQUE INDEX devices_assist_id ON devices(assist_id);
PRAGMA user_version=11;
