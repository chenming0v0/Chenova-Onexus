// SPDX-License-Identifier: AGPL-3.0-only
import { accountSession, accountTokenBatch, accountView } from "./auth";
import type { AccountSummary } from "./auth";
import { b64, decode, issueToken, objectId, random, sha } from "./crypto";
import { batch, guard, live, sql } from "./db";
import { fail, json } from "./errors";
import { ip, rate } from "./rate";
import type { Context } from "./types";
import { body } from "./validation";

const REQUEST_TTL_SECONDS = 180;
const POLL_INTERVAL_SECONDS = 5;

type PreviewRow = AccountSummary & {
  request_id: string;
  device_name: string;
  verification_code: string;
  expires_at: number;
};
type ClaimRow = { expired: number } & (
  { state: "approved"; approved_account_id: string } |
  { state: "pending" | "consumed" | "cancelled"; approved_account_id: null }
);

function verificationCode() {
  const value = new Uint32Array(1);
  const space = 1_000_000;
  const cutoff = Math.floor(2 ** 32 / space) * space;
  do { crypto.getRandomValues(value); } while (value[0] >= cutoff);
  return String(value[0] % space).padStart(6, "0");
}

function requestGuards(c: Context, id: string, hash?: string) {
  const lookup = hash === undefined
    ? guard(c.env, "NOT_FOUND", "EXISTS(SELECT 1 FROM qr_login_requests WHERE request_id=?)", id)
    : guard(c.env, "NOT_FOUND", "EXISTS(SELECT 1 FROM qr_login_requests WHERE request_id=? AND claim_hash=?)", id, hash);
  return [lookup, guard(c.env, "CHALLENGE_EXPIRED", `EXISTS(SELECT 1 FROM qr_login_requests
    WHERE request_id=? AND expires_at>unixepoch() AND state<>'consumed')`, id)];
}

async function claimHash(c: Context) {
  const { claim_secret } = await body<{ claim_secret: string }>(c.request, "QrLoginClaimRequest", 404);
  return sha(decode(claim_secret, 32));
}

export async function createQrLogin(c: Context) {
  const { device_name } = await body<{ device_name: string }>(c.request, "QrLoginCreateRequest");
  await rate(c, `qr-login-create:${ip(c)}`, 5, 60);
  const request_id = objectId();
  const secret = random(32);
  const hash = await sha(secret);
  const verification_code = verificationCode();
  const expires_at = c.now + REQUEST_TTL_SECONDS;
  await batch(c.env, [sql(c.env, `INSERT INTO qr_login_requests(request_id,claim_hash,device_name,verification_code,expires_at)
    VALUES(?,?,?,?,?)`, request_id, hash, device_name, verification_code, expires_at)]);
  return json({ request_id, claim_secret: b64(secret), verification_code, expires_at, poll_interval_seconds: POLL_INTERVAL_SECONDS }, 201);
}

export async function previewQrLogin(c: Context, id: string) {
  const results = await batch<PreviewRow>(c.env, [live(c), ...requestGuards(c, id),
    guard(c.env, "STATE_CONFLICT", "EXISTS(SELECT 1 FROM qr_login_requests WHERE request_id=? AND state='pending')", id),
    sql(c.env, `SELECT q.request_id,q.device_name,q.verification_code,q.expires_at,a.account_id,a.username,a.created_at
      FROM qr_login_requests q JOIN accounts a ON a.account_id=? WHERE q.request_id=?`, c.principal!.account_id, id)
  ]);
  const row = results.at(-1)!.results[0];
  const { request_id, device_name, verification_code, expires_at } = row;
  return json({ request_id, device_name, verification_code, expires_at, account: accountView(row) });
}

export async function approveQrLogin(c: Context, id: string) {
  const principal = c.principal!;
  const input = await body<{ account_id: string; verification_code: string }>(c.request, "QrLoginApproveRequest");
  await batch(c.env, [live(c), ...requestGuards(c, id),
    guard(c.env, "STATE_CONFLICT", `?=? AND EXISTS(SELECT 1 FROM qr_login_requests
      WHERE request_id=? AND state='pending' AND verification_code=?)`, input.account_id, principal.account_id, id, input.verification_code),
    sql(c.env, `UPDATE qr_login_requests SET state='approved',approved_account_id=?,approver_token_hash=?
      WHERE request_id=?`, principal.account_id, principal.token_hash, id)
  ]);
  return json({ state: "approved" });
}

export async function pollQrLogin(c: Context, id: string) {
  const hash = await claimHash(c);
  const [lookup] = await batch<ClaimRow>(c.env, [sql(c.env, `SELECT state,approved_account_id,expires_at<=unixepoch() AS expired
    FROM qr_login_requests WHERE request_id=? AND claim_hash=?`, id, hash)]);
  const row = lookup.results[0];
  if (!row) fail(404, "NOT_FOUND");
  if (row.expired || row.state === "consumed") fail(410, "CHALLENGE_EXPIRED", "扫码登录请求已过期或已领取。");
  if (row.state === "pending") return json({ state: "pending" });
  if (row.state !== "approved") fail(409, "STATE_CONFLICT", "扫码登录请求已取消。");

  const accountId = row.approved_account_id;
  const token = await issueToken("a1");
  const { expires, statements } = accountTokenBatch(c.env, accountId, token.hash, c.now);
  // 初次查询用于尽快返回待确认。发令牌前在同一批事务内重查请求和原审批凭据。
  const results = await batch<AccountSummary>(c.env, [...requestGuards(c, id, hash),
    guard(c.env, "STATE_CONFLICT", `EXISTS(SELECT 1 FROM qr_login_requests q
      JOIN credentials t ON t.token_hash=q.approver_token_hash AND t.account_id=q.approved_account_id
      JOIN accounts a ON a.account_id=t.account_id
      WHERE q.request_id=? AND q.state='approved' AND q.approved_account_id=?
        AND t.device_id IS NULL AND t.expires_at>unixepoch() AND a.state='active')`, id, accountId),
    ...statements,
    sql(c.env, `UPDATE qr_login_requests SET state='consumed',approved_account_id=NULL,approver_token_hash=NULL
      WHERE request_id=?`, id),
    sql(c.env, "SELECT account_id,username,created_at FROM accounts WHERE account_id=?", accountId)
  ]);
  return json({ state: "complete", login: accountSession(results.at(-1)!.results[0], token.token, expires) });
}

export async function cancelQrLogin(c: Context, id: string) {
  const hash = await claimHash(c);
  await batch(c.env, [...requestGuards(c, id, hash),
    guard(c.env, "STATE_CONFLICT", "EXISTS(SELECT 1 FROM qr_login_requests WHERE request_id=? AND state IN ('pending','approved'))", id),
    sql(c.env, `UPDATE qr_login_requests SET state='cancelled',approved_account_id=NULL,approver_token_hash=NULL
      WHERE request_id=?`, id)
  ]);
  return json({ state: "cancelled" });
}
