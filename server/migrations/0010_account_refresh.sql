-- SPDX-License-Identifier: AGPL-3.0-only
CREATE TABLE account_refresh_sessions (
    refresh_hash TEXT PRIMARY KEY NOT NULL,
    account_id TEXT NOT NULL REFERENCES accounts(account_id),
    expires_at INTEGER NOT NULL,
    current_access_hash TEXT NOT NULL,
    previous_access_hash TEXT
);
CREATE INDEX refresh_sessions_account ON account_refresh_sessions(account_id);
CREATE INDEX refresh_sessions_expiry ON account_refresh_sessions(expires_at);
CREATE UNIQUE INDEX refresh_sessions_current ON account_refresh_sessions(current_access_hash);
CREATE UNIQUE INDEX refresh_sessions_previous ON account_refresh_sessions(previous_access_hash) WHERE previous_access_hash IS NOT NULL;
-- 清理过期登录和主动退出都通过同一删除路径撤销其访问令牌。
CREATE TRIGGER revoke_refresh_access AFTER DELETE ON account_refresh_sessions
BEGIN
    DELETE FROM tokens WHERE hash IN (OLD.current_access_hash, OLD.previous_access_hash);
END;
PRAGMA user_version=10;
