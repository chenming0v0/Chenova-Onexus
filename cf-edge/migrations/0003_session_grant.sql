-- SPDX-License-Identifier: AGPL-3.0-only
-- 保留全部旧会话与邮箱水位；原有记录始终只具备诊断权限。
ALTER TABLE sessions ADD COLUMN requested_grant TEXT NOT NULL DEFAULT 'diagnostic_echo'
 CHECK(requested_grant IN ('diagnostic_echo','media_session'));
ALTER TABLE events ADD COLUMN requested_grant TEXT NOT NULL DEFAULT 'diagnostic_echo'
 CHECK(requested_grant IN ('diagnostic_echo','media_session'));
CREATE TRIGGER session_grant_immutable BEFORE UPDATE OF requested_grant ON sessions
 WHEN NEW.requested_grant IS NOT OLD.requested_grant BEGIN
 SELECT RAISE(ABORT,'STATE_CONFLICT');
END;
-- 提示永久携带所属会话的权限，不因会话后来被清理而丢失。
DROP TRIGGER session_created;
CREATE TRIGGER session_created AFTER INSERT ON sessions BEGIN
 INSERT INTO events(recipient,session_id,session_revision,event_type,created_at,expires_at,requested_grant)
 VALUES(NEW.target_id,NEW.session_id,NEW.revision,'session_requested',NEW.updated_at,NEW.updated_at+300,NEW.requested_grant);
END;
DROP TRIGGER session_changed;
CREATE TRIGGER session_changed AFTER UPDATE OF revision ON sessions WHEN NEW.revision<>OLD.revision BEGIN
 INSERT INTO events(recipient,session_id,session_revision,event_type,created_at,expires_at,requested_grant)
 SELECT device_id,NEW.session_id,NEW.revision,
 CASE NEW.state WHEN 'accepted' THEN CASE WHEN OLD.state='pending' THEN 'session_accepted' ELSE 'candidates_updated' END
 WHEN 'rejected' THEN 'session_rejected' WHEN 'closed' THEN 'session_closed' WHEN 'expired' THEN 'session_expired' END,
 NEW.updated_at,NEW.updated_at+300,NEW.requested_grant FROM devices WHERE device_id IN(NEW.initiator_id,NEW.target_id);
END;
