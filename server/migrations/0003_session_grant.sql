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
PRAGMA user_version=3;
