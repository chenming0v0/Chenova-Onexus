// SPDX-License-Identifier: AGPL-3.0-only
import { b64, random, derive, checkPassword, issueToken, objectId, sha } from "./crypto";
import { batch, guard, live, read, sql } from "./db";
import { fail, json } from "./errors";
import { body } from "./validation";
import { ip, rate } from "./rate";
import type { AccountRow, Bindings, Context, Principal } from "./types";
export type AccountSummary = Pick<AccountRow, "account_id" | "username" | "created_at">;
export const accountView = (a: AccountSummary) => ({ account_id: a.account_id, username: a.username, created_at: a.created_at });
export const accountSession = (a: AccountSummary, token: string, expires: number) => ({
  access_token: token, token_type: "Bearer", expires_at: expires, account: accountView(a)
});
export function accountTokenBatch(env: Bindings, accountId: string, hash: string, now: number) {
  const expires = now + 86400;
  return {expires, statements: [
    sql(env, "DELETE FROM credentials WHERE account_id=? AND device_id IS NULL AND expires_at<=?", accountId, now),
    guard(env, "QUOTA_EXCEEDED", "(SELECT COUNT(*) FROM credentials WHERE account_id=? AND device_id IS NULL)<20", accountId),
    sql(env, "INSERT INTO credentials(token_hash,account_id,expires_at,created_at) VALUES(?,?,?,?)", hash, accountId, expires, now)
  ]};
}
export function registrationMode(c: Context) {
  return c.env.REGISTRATION_MODE === "open" ? "open" : c.env.REGISTRATION_MODE === "invite" ? "invite" : "closed";
}
export async function authenticate(c: Context, allowed: Principal["kind"][]) {
  const raw = c.request.headers.get("authorization") || "";
  if (!/^Bearer [ad]1_[A-Za-z0-9_-]{43}$/.test(raw)) fail(401,"UNAUTHENTICATED");
  const token = raw.slice(7), hash = await sha(token);
  const [result] = await batch<{ account_id: string; device_id: string | null }>(c.env, [sql(c.env, `SELECT t.account_id,t.device_id
    FROM credentials t JOIN accounts a USING(account_id) LEFT JOIN devices d ON d.device_id=t.device_id
    WHERE t.token_hash=? AND t.expires_at>? AND a.state='active' AND (t.device_id IS NULL OR d.revoked_at IS NULL)`,hash,c.now)]);
  const row = result.results[0]; if (!row) fail(401,"UNAUTHENTICATED");
  const kind = row.device_id ? "device" : "account";
  if (token.startsWith("a1_") !== (kind === "account")) fail(401,"UNAUTHENTICATED");
  if (!allowed.includes(kind)) fail(403,"FORBIDDEN");
  c.principal = { ...row, kind, token_hash: hash };
  await rate(c, `principal:${row.device_id || row.account_id}`, 60, 60);
}
export async function register(c: Context) {
  const mode = registrationMode(c); if (mode === "closed") fail(403,"REGISTRATION_CLOSED");
  await rate(c, `register:${ip(c)}`,5,3600);
  const input = await body<{ username: string; password: string; invite_code?: string }>(c.request,"RegisterAccountRequest");
  const invite = input.invite_code ? await sha(input.invite_code) : "";
  if (mode === "invite") {
    const [r] = await batch(c.env,[sql(c.env,"SELECT 1 FROM invites WHERE code_hash=? AND expires_at>? AND consumed_by IS NULL",invite,c.now)]);
    if (!r.results.length) fail(403,"INVITE_INVALID");
  }
  const salt = b64(random(16)), hash = await derive(input.password,salt), id = objectId();
  const statements = [guard(c.env,"USERNAME_TAKEN","NOT EXISTS(SELECT 1 FROM accounts WHERE username=?)",input.username)];
  if (mode === "invite") statements.push(guard(c.env,"INVITE_INVALID","EXISTS(SELECT 1 FROM invites WHERE code_hash=? AND expires_at>? AND consumed_by IS NULL)",invite,c.now));
  statements.push(sql(c.env,"INSERT INTO accounts(account_id,username,salt,password_hash,created_at) VALUES(?,?,?,?,?)",id,input.username,salt,hash,c.now));
  if (mode === "invite") statements.push(sql(c.env,"UPDATE invites SET consumed_by=?,consumed_at=? WHERE code_hash=?",id,c.now,invite));
  await batch(c.env,statements);
  return json({account_id:id,username:input.username,created_at:c.now},201);
}
export async function login(c: Context) {
  await rate(c,`login-ip:${ip(c)}`,60,60);
  const input = await body<{username:string;password:string}>(c.request,"LoginRequest");
  await rate(c,`login-name:${ip(c)}:${input.username}`,10,60);
  const [rows] = await batch<AccountRow>(c.env,[sql(c.env,"SELECT * FROM accounts WHERE username=?",input.username)]);
  const row = rows.results[0];
  const ok = await checkPassword(input.password,row?.salt || b64(new Uint8Array(16)),row?.password_hash || b64(new Uint8Array(32)));
  if (!ok || !row || row.state !== "active") fail(401,"INVALID_CREDENTIALS","用户名或密码错误。");
  const { token, hash } = await issueToken("a1");
  const { expires, statements } = accountTokenBatch(c.env, row.account_id, hash, c.now);
  await batch(c.env,[guard(c.env,"UNAUTHENTICATED","EXISTS(SELECT 1 FROM accounts WHERE account_id=? AND state='active' AND password_hash=?)",row.account_id,row.password_hash),
    ...statements]);
  return json(accountSession(row, token, expires));
}
export async function logout(c: Context) {
  await batch(c.env,[live(c),sql(c.env,"DELETE FROM credentials WHERE token_hash=?",c.principal!.token_hash)]);
  return new Response(null,{status:204});
}
export async function account(c: Context) {
  const rows = await read<AccountRow>(c,sql(c.env,"SELECT * FROM accounts WHERE account_id=?",c.principal!.account_id));
  return json(accountView(rows[0]));
}
