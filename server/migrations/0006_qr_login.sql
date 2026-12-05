-- SPDX-License-Identifier: AGPL-3.0-only
CREATE TABLE qr_login_requests (
  request_id TEXT PRIMARY KEY,
  claim_hash TEXT NOT NULL,
  device_name TEXT NOT NULL,
  verification_code TEXT NOT NULL,
  expires_at INTEGER NOT NULL,
  state TEXT NOT NULL DEFAULT 'pending' CHECK(state IN ('pending','approved','consumed','cancelled')),
  approved_account_id TEXT REFERENCES accounts(account_id) ON DELETE CASCADE,
  approver_token_hash TEXT,
  CHECK(
    (state='approved' AND approved_account_id IS NOT NULL AND approver_token_hash IS NOT NULL)
    OR (state<>'approved' AND approved_account_id IS NULL AND approver_token_hash IS NULL)
  )
);
CREATE INDEX qr_login_expiry ON qr_login_requests(expires_at);
PRAGMA user_version=6;
