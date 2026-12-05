-- SPDX-License-Identifier: AGPL-3.0-only
ALTER TABLE sessions ADD COLUMN route_kind TEXT;
ALTER TABLE sessions ADD COLUMN route_audience TEXT;
ALTER TABLE sessions ADD COLUMN route_client_key TEXT;
ALTER TABLE sessions ADD COLUMN route_offer TEXT;
ALTER TABLE sessions ADD COLUMN route_relay INTEGER NOT NULL DEFAULT 0;
CREATE TABLE sponsored_routes (
    route_id TEXT PRIMARY KEY,
    session_id TEXT NOT NULL,
    sponsor TEXT NOT NULL REFERENCES devices(device_id),
    sponsor_token TEXT NOT NULL,
    guest_id TEXT NOT NULL,
    guest_key TEXT NOT NULL,
    issuer TEXT NOT NULL,
    sponsor_nonce TEXT NOT NULL,
    guest_nonce TEXT NOT NULL,
    expires_at INTEGER NOT NULL,
    closed INTEGER NOT NULL DEFAULT 0,
    UNIQUE(sponsor,session_id)
);
PRAGMA user_version=9;
