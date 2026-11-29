// SPDX-License-Identifier: AGPL-3.0-only
import { batch,sql } from "./db";
import type { Bindings } from "./types";
export async function maintain(env:Bindings,now=Math.floor(Date.now()/1000)) {
  // 每次 cron 各表最多回收 200 行；授权截止在请求路径即时判断。
  await batch(env,[
    sql(env,`UPDATE sessions SET state='expired',revision=revision+1,terminal_at=expires_at,updated_at=?,
      admission_secret=NULL,context_id=NULL,admission_expires_at=NULL,initiator_candidates='[]',target_candidates='[]'
      WHERE session_id IN(SELECT session_id FROM sessions WHERE state IN('pending','accepted') AND expires_at<=? ORDER BY expires_at LIMIT 200)`,now,now),
    sql(env,"UPDATE sessions SET admission_secret=NULL,context_id=NULL,admission_expires_at=NULL WHERE session_id IN(SELECT session_id FROM sessions WHERE admission_expires_at<=? LIMIT 200)",now),
    sql(env,"DELETE FROM sessions WHERE session_id IN(SELECT session_id FROM sessions WHERE terminal_at<=? LIMIT 200)",now-300),
    sql(env,"DELETE FROM events WHERE event_id IN(SELECT event_id FROM events WHERE expires_at<=? ORDER BY expires_at LIMIT 200)",now),
    ...["credentials","challenges","idempotency","invites"].map(table=>sql(env,`DELETE FROM ${table} WHERE rowid IN(SELECT rowid FROM ${table} WHERE expires_at<=? ORDER BY expires_at LIMIT 200)`,now)),
    sql(env,"DELETE FROM rate_limits WHERE key IN(SELECT key FROM rate_limits WHERE resets_at<=? ORDER BY resets_at LIMIT 200)",now)
  ]);
}
