-- SPDX-License-Identifier: AGPL-3.0-only
-- 不延长旧授权；已批准旧媒体需重新申请后才能获得滚动租约。
ALTER TABLE sessions ADD COLUMN coordination_expires_at INTEGER;
ALTER TABLE sessions ADD COLUMN media_lease_max_expires_at INTEGER;
ALTER TABLE sessions ADD COLUMN initiator_lease_expires_at INTEGER;
ALTER TABLE sessions ADD COLUMN target_lease_expires_at INTEGER;
ALTER TABLE sessions ADD COLUMN initiator_lease_generation INTEGER NOT NULL DEFAULT 0;
ALTER TABLE sessions ADD COLUMN target_lease_generation INTEGER NOT NULL DEFAULT 0;
UPDATE sessions SET coordination_expires_at=expires_at WHERE state='accepted';
PRAGMA user_version=4;
