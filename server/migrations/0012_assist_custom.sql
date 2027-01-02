-- SPDX-License-Identifier: AGPL-3.0-only
ALTER TABLE assist_codes ADD COLUMN custom_hash TEXT;
PRAGMA user_version=12;
