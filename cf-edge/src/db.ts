// SPDX-License-Identifier: AGPL-3.0-only
import { objectId, b64, random } from "./crypto";
import { ApiError } from "./errors";
import type { Bindings, Context } from "./types";
type Value = string | number | null;
export const sql = (env: Bindings, query: string, ...values: Value[]) => env.DB.prepare(query).bind(...values);
export const guard = (env: Bindings, code: string, condition: string, ...values: Value[]) => sql(env,
  `INSERT INTO assertions (code, ok) SELECT ?, CASE WHEN (${condition}) THEN 1 ELSE 0 END`, code, ...values);
const failures: Record<string, [number, string, number?]> = {
  UNAUTHENTICATED: [401, "凭据无效或已撤销。"], NOT_FOUND: [404, "资源不存在或不可见。"],
  USERNAME_TAKEN: [409, "用户名已使用。"], INVITE_INVALID: [403, "邀请码无效或已使用。"],
  DEVICE_ID_CONFLICT: [409, "设备身份冲突。"], DEVICE_OFFLINE: [409, "目标设备未等待连接。"],
  STATE_CONFLICT: [409, "状态或修订号冲突。"], IDEMPOTENCY_CONFLICT: [409, "幂等键正文不一致。"],
  CHALLENGE_EXPIRED: [410, "挑战已过期或已消费。"], SESSION_EXPIRED: [410, "会话已过期。"],
  QUOTA_EXCEEDED: [429, "资源数量已达到上限。", 60], RATE_LIMITED: [429, "请求过于频繁。", 30]
};
export async function batch<T = Record<string, unknown>>(env: Bindings, statements: D1PreparedStatement[]): Promise<D1Result<T>[]> {
  try { return await env.DB.batch<T>(statements); }
  catch (error) {

    const message = String(error);
    for (const [code, [status, text, retry]] of Object.entries(failures)) {
      if (message.includes(code)) throw new ApiError(status, code, text, retry);
    }
    throw new ApiError(503, "STORE_UNAVAILABLE", "存储暂不可用。", 30);
  }
}
export function live(c: Context) {
  const p = c.principal!;
  return guard(c.env, "UNAUTHENTICATED", `EXISTS (SELECT 1 FROM credentials t JOIN accounts a USING(account_id)
    LEFT JOIN devices d ON d.device_id=t.device_id WHERE t.token_hash=? AND t.expires_at>?
    AND a.state='active' AND (t.device_id IS NULL OR d.revoked_at IS NULL))`, p.token_hash, c.now);
}
export async function read<T>(c: Context, statement: D1PreparedStatement): Promise<T[]> {
  const result = await batch<T>(c.env, [live(c), statement]); return result[1].results;
}
export async function instance(env: Bindings) {
  const result = await batch<{ instance_id: string; cursor_key: string }>(env, [
    sql(env, "INSERT OR IGNORE INTO instance (singleton,instance_id,cursor_key) VALUES (1,?,?)", objectId(), b64(random(32))),
    sql(env, "SELECT instance_id,cursor_key FROM instance WHERE singleton=1")
  ]);
  return result[1].results[0];
}
