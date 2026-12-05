-- SPDX-License-Identifier: AGPL-3.0-only
CREATE TABLE assist_codes (
    device_id TEXT PRIMARY KEY REFERENCES devices(device_id) ON DELETE CASCADE,
    challenge_id TEXT NOT NULL UNIQUE,
    code_digest TEXT NOT NULL UNIQUE,
    expires_at INTEGER NOT NULL
);
ALTER TABLE sessions ADD COLUMN assist_challenge_id TEXT;
PRAGMA user_version=8;
