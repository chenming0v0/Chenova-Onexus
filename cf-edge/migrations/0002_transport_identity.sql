-- SPDX-License-Identifier: AGPL-3.0-only
-- 旧协调窗口属于 ornova/0.1，升级后重新申请；保留有效幂等记录以返回 410。
DELETE FROM events;
DELETE FROM sessions;
ALTER TABLE sessions ADD COLUMN initiator_transport_identity TEXT;
ALTER TABLE sessions ADD COLUMN target_transport_identity TEXT;
CREATE INDEX sessions_account ON sessions(account_id);
CREATE INDEX sessions_terminal ON sessions(terminal_at);
CREATE INDEX sessions_state_expiry ON sessions(state,expires_at);
