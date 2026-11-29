-- SPDX-License-Identifier: AGPL-3.0-only
PRAGMA foreign_keys = ON;
CREATE TABLE instance (singleton INTEGER PRIMARY KEY CHECK(singleton=1), instance_id TEXT NOT NULL, cursor_key TEXT NOT NULL);
CREATE TABLE accounts (
 account_id TEXT PRIMARY KEY, username TEXT NOT NULL UNIQUE, salt TEXT NOT NULL, password_hash TEXT NOT NULL,
 password_params TEXT NOT NULL DEFAULT 'scrypt:N=32768,r=8,p=3,dklen=32', created_at INTEGER NOT NULL,
 state TEXT NOT NULL DEFAULT 'active' CHECK(state IN ('active','suspended'))
);
CREATE TABLE invites (code_hash TEXT PRIMARY KEY, expires_at INTEGER NOT NULL, consumed_by TEXT, consumed_at INTEGER);
CREATE TABLE devices (
 device_id TEXT PRIMARY KEY, account_id TEXT NOT NULL REFERENCES accounts(account_id), public_key TEXT NOT NULL,
 fingerprint TEXT NOT NULL, display_name TEXT NOT NULL, platform TEXT NOT NULL, created_at INTEGER NOT NULL,
 revoked_at INTEGER, lease_expires_at INTEGER NOT NULL DEFAULT 0, listening_until INTEGER NOT NULL DEFAULT 0,
 polling_until INTEGER NOT NULL DEFAULT 0, last_lease_at INTEGER NOT NULL DEFAULT 0, pruned_through INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX devices_owner ON devices(account_id,created_at,device_id);
CREATE TABLE credentials (
 token_hash TEXT PRIMARY KEY, account_id TEXT NOT NULL REFERENCES accounts(account_id),
 device_id TEXT REFERENCES devices(device_id), expires_at INTEGER NOT NULL, created_at INTEGER NOT NULL
);
CREATE UNIQUE INDEX credentials_device ON credentials(device_id) WHERE device_id IS NOT NULL;
CREATE INDEX credentials_account ON credentials(account_id,expires_at);
CREATE INDEX credentials_expiry ON credentials(expires_at);
CREATE TABLE challenges (
 challenge_id TEXT PRIMARY KEY, account_id TEXT NOT NULL REFERENCES accounts(account_id), device_id TEXT NOT NULL,
 public_key TEXT NOT NULL, response_json TEXT NOT NULL, expires_at INTEGER NOT NULL, consumed_at INTEGER
);
CREATE INDEX challenges_owner ON challenges(account_id,expires_at);
CREATE INDEX challenges_expiry ON challenges(expires_at);
CREATE TABLE sessions (
 session_id TEXT PRIMARY KEY, account_id TEXT NOT NULL REFERENCES accounts(account_id),
 initiator_id TEXT NOT NULL REFERENCES devices(device_id), target_id TEXT NOT NULL REFERENCES devices(device_id),
 initiator_key TEXT NOT NULL, initiator_fingerprint TEXT NOT NULL, target_key TEXT NOT NULL, target_fingerprint TEXT NOT NULL,
 state TEXT NOT NULL CHECK(state IN ('pending','accepted','rejected','closed','expired')), revision INTEGER NOT NULL DEFAULT 1,
 created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL, expires_at INTEGER NOT NULL, terminal_at INTEGER,
 context_id TEXT, admission_secret TEXT, admission_expires_at INTEGER, close_reason TEXT,
 initiator_generation INTEGER NOT NULL DEFAULT 0, target_generation INTEGER NOT NULL DEFAULT 0,
 initiator_candidates TEXT NOT NULL DEFAULT '[]', target_candidates TEXT NOT NULL DEFAULT '[]',
 initiator_body_hash TEXT, target_body_hash TEXT, initiator_receipt INTEGER NOT NULL DEFAULT 0, target_receipt INTEGER NOT NULL DEFAULT 0,
 CHECK(initiator_id<>target_id)
);
CREATE INDEX sessions_initiator ON sessions(initiator_id,created_at,session_id);
CREATE INDEX sessions_target ON sessions(target_id,created_at,session_id);
CREATE INDEX sessions_expiry ON sessions(expires_at);
CREATE TABLE events (
 event_id INTEGER PRIMARY KEY AUTOINCREMENT, recipient TEXT NOT NULL REFERENCES devices(device_id),
 session_id TEXT NOT NULL, session_revision INTEGER NOT NULL, event_type TEXT NOT NULL,
 created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL
);
CREATE INDEX events_recipient ON events(recipient,event_id);
CREATE INDEX events_expiry ON events(expires_at);
CREATE TABLE idempotency (
 principal TEXT NOT NULL, operation TEXT NOT NULL, key TEXT NOT NULL, body_hash TEXT NOT NULL,
 session_id TEXT NOT NULL, expires_at INTEGER NOT NULL, PRIMARY KEY(principal,operation,key)
);
CREATE INDEX idempotency_expiry ON idempotency(expires_at);
CREATE TABLE rate_limits (key TEXT PRIMARY KEY, count INTEGER NOT NULL, resets_at INTEGER NOT NULL);
CREATE INDEX rate_expiry ON rate_limits(resets_at);
-- 条件检查失败必须中断整个 batch；零行 UPDATE 本身不会回滚事务。
CREATE TABLE assertions (code TEXT NOT NULL, ok INTEGER NOT NULL);
CREATE TRIGGER assertions_clear AFTER INSERT ON assertions WHEN NEW.ok=1 BEGIN
 DELETE FROM assertions WHERE rowid=NEW.rowid;
END;
-- 通知由数据库触发器绑定实际写入，竞争失败不会制造成功通知。
CREATE TRIGGER session_created AFTER INSERT ON sessions BEGIN
 INSERT INTO events(recipient,session_id,session_revision,event_type,created_at,expires_at)
 VALUES(NEW.target_id,NEW.session_id,NEW.revision,'session_requested',NEW.updated_at,NEW.updated_at+300);
END;
CREATE TRIGGER session_changed AFTER UPDATE OF revision ON sessions WHEN NEW.revision<>OLD.revision BEGIN
 INSERT INTO events(recipient,session_id,session_revision,event_type,created_at,expires_at)
 SELECT device_id,NEW.session_id,NEW.revision,
 CASE NEW.state WHEN 'accepted' THEN CASE WHEN OLD.state='pending' THEN 'session_accepted' ELSE 'candidates_updated' END
 WHEN 'rejected' THEN 'session_rejected' WHEN 'closed' THEN 'session_closed' WHEN 'expired' THEN 'session_expired' END,
 NEW.updated_at,NEW.updated_at+300 FROM devices WHERE device_id IN(NEW.initiator_id,NEW.target_id);
END;
CREATE TRIGGER event_pruned BEFORE DELETE ON events BEGIN
 UPDATE devices SET pruned_through=MAX(pruned_through,OLD.event_id) WHERE device_id=OLD.recipient;
END;
CREATE TRIGGER mailbox_bounded AFTER INSERT ON events BEGIN
 DELETE FROM events WHERE event_id IN (SELECT event_id FROM events WHERE recipient=NEW.recipient ORDER BY event_id DESC LIMIT -1 OFFSET 128);
END;
CREATE TRIGGER assert_unauthenticated BEFORE INSERT ON assertions WHEN NEW.ok=0 AND NEW.code='UNAUTHENTICATED' BEGIN SELECT RAISE(ABORT,'UNAUTHENTICATED'); END;
CREATE TRIGGER assert_not_found BEFORE INSERT ON assertions WHEN NEW.ok=0 AND NEW.code='NOT_FOUND' BEGIN SELECT RAISE(ABORT,'NOT_FOUND'); END;
CREATE TRIGGER assert_username_taken BEFORE INSERT ON assertions WHEN NEW.ok=0 AND NEW.code='USERNAME_TAKEN' BEGIN SELECT RAISE(ABORT,'USERNAME_TAKEN'); END;
CREATE TRIGGER assert_invite_invalid BEFORE INSERT ON assertions WHEN NEW.ok=0 AND NEW.code='INVITE_INVALID' BEGIN SELECT RAISE(ABORT,'INVITE_INVALID'); END;
CREATE TRIGGER assert_device_id_conflict BEFORE INSERT ON assertions WHEN NEW.ok=0 AND NEW.code='DEVICE_ID_CONFLICT' BEGIN SELECT RAISE(ABORT,'DEVICE_ID_CONFLICT'); END;
CREATE TRIGGER assert_device_offline BEFORE INSERT ON assertions WHEN NEW.ok=0 AND NEW.code='DEVICE_OFFLINE' BEGIN SELECT RAISE(ABORT,'DEVICE_OFFLINE'); END;
CREATE TRIGGER assert_state_conflict BEFORE INSERT ON assertions WHEN NEW.ok=0 AND NEW.code='STATE_CONFLICT' BEGIN SELECT RAISE(ABORT,'STATE_CONFLICT'); END;
CREATE TRIGGER assert_idempotency_conflict BEFORE INSERT ON assertions WHEN NEW.ok=0 AND NEW.code='IDEMPOTENCY_CONFLICT' BEGIN SELECT RAISE(ABORT,'IDEMPOTENCY_CONFLICT'); END;
CREATE TRIGGER assert_challenge_expired BEFORE INSERT ON assertions WHEN NEW.ok=0 AND NEW.code='CHALLENGE_EXPIRED' BEGIN SELECT RAISE(ABORT,'CHALLENGE_EXPIRED'); END;
CREATE TRIGGER assert_session_expired BEFORE INSERT ON assertions WHEN NEW.ok=0 AND NEW.code='SESSION_EXPIRED' BEGIN SELECT RAISE(ABORT,'SESSION_EXPIRED'); END;
CREATE TRIGGER assert_quota_exceeded BEFORE INSERT ON assertions WHEN NEW.ok=0 AND NEW.code='QUOTA_EXCEEDED' BEGIN SELECT RAISE(ABORT,'QUOTA_EXCEEDED'); END;
CREATE TRIGGER assert_rate_limited BEFORE INSERT ON assertions WHEN NEW.ok=0 AND NEW.code='RATE_LIMITED' BEGIN SELECT RAISE(ABORT,'RATE_LIMITED'); END;
