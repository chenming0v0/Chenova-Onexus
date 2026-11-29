-- D1 初始化：wrangler d1 execute mofo --file=schema.sql
-- SPDX-License-Identifier: AGPL-3.0-or-later

CREATE TABLE IF NOT EXISTS devices (
  device_id    TEXT PRIMARY KEY,
  ed25519_pub  TEXT NOT NULL,
  name         TEXT,
  udp_port     INTEGER,
  observed_ip  TEXT,
  last_seen_at INTEGER NOT NULL,
  created_at   INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS candidates (
  id           INTEGER PRIMARY KEY AUTOINCREMENT,
  device_id    TEXT NOT NULL,
  type         TEXT NOT NULL,
  ip           TEXT NOT NULL,
  port         INTEGER NOT NULL,
  submitted_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_candidates_device ON candidates(device_id, submitted_at DESC);

CREATE TABLE IF NOT EXISTS sessions (
  session_id  TEXT PRIMARY KEY,
  host_id     TEXT NOT NULL,
  client_id   TEXT NOT NULL,
  created_at  INTEGER NOT NULL,
  expires_at  INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_sessions_host ON sessions(host_id, expires_at);
CREATE INDEX IF NOT EXISTS idx_sessions_client ON sessions(client_id, expires_at);

CREATE TABLE IF NOT EXISTS accounts (
  account_id  TEXT PRIMARY KEY,
  username    TEXT NOT NULL UNIQUE,
  pw_hash     TEXT NOT NULL,
  created_at  INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS account_devices (
  account_id TEXT NOT NULL,
  device_id  TEXT NOT NULL,
  bound_at   INTEGER NOT NULL,
  PRIMARY KEY (account_id, device_id)
);

CREATE TABLE IF NOT EXISTS blacklist (
  device_id TEXT PRIMARY KEY,
  reason    TEXT,
  added_at  INTEGER NOT NULL
);
