// SPDX-License-Identifier: AGPL-3.0-only
import { sha } from "./crypto";
import { sql, batch } from "./db";
import { fail } from "./errors";
import type { Context } from "./types";
export async function rate(c: Context, key: string, limit: number, seconds: number) {
  const reset = c.now + seconds;
  const [result] = await batch<{ count: number; resets_at: number }>(c.env, [sql(c.env, `INSERT INTO rate_limits(key,count,resets_at) VALUES (?,1,?)
    ON CONFLICT(key) DO UPDATE SET count=CASE WHEN resets_at<=? THEN 1 ELSE count+1 END,
    resets_at=CASE WHEN resets_at<=? THEN excluded.resets_at ELSE resets_at END
    RETURNING count,resets_at`, await sha(key), reset, c.now, c.now)]);
  if (result.results[0].count > limit) fail(429,"RATE_LIMITED","请求过于频繁。",Math.max(1,result.results[0].resets_at-c.now));
}
export const ip = (c: Context) => c.request.headers.get("CF-Connecting-IP") || "unknown";
