-- SPDX-License-Identifier: AGPL-3.0-only
-- 不延长旧授权；已批准旧媒体需重新申请后才能获得滚动租约。
ALTER TABLE sessions ADD COLUMN coordination_expires_at INTEGER;
ALTER TABLE sessions ADD COLUMN media_lease_max_expires_at INTEGER;
ALTER TABLE sessions ADD COLUMN initiator_lease_expires_at INTEGER;
ALTER TABLE sessions ADD COLUMN target_lease_expires_at INTEGER;
ALTER TABLE sessions ADD COLUMN initiator_lease_generation INTEGER NOT NULL DEFAULT 0;
ALTER TABLE sessions ADD COLUMN target_lease_generation INTEGER NOT NULL DEFAULT 0;
UPDATE sessions SET coordination_expires_at=expires_at WHERE state='accepted';
DROP TRIGGER session_changed;
CREATE TRIGGER session_changed AFTER UPDATE OF revision ON sessions WHEN NEW.revision<>OLD.revision BEGIN
 INSERT INTO events(recipient,session_id,session_revision,event_type,created_at,expires_at,requested_grant)
 SELECT device_id,NEW.session_id,NEW.revision,
 CASE NEW.state WHEN 'accepted' THEN CASE WHEN OLD.state='pending' THEN 'session_accepted'
 WHEN NEW.initiator_lease_generation<>OLD.initiator_lease_generation OR NEW.target_lease_generation<>OLD.target_lease_generation THEN 'session_lease_renewed'
 ELSE 'candidates_updated' END
 WHEN 'rejected' THEN 'session_rejected' WHEN 'closed' THEN 'session_closed' WHEN 'expired' THEN 'session_expired' END,
 NEW.updated_at,NEW.updated_at+300,NEW.requested_grant FROM devices WHERE device_id IN(NEW.initiator_id,NEW.target_id);
END;
