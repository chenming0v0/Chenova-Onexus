// SPDX-License-Identifier: AGPL-3.0-only
import { guard, sql } from "./db";
import type { Context } from "./types";
// 写入事务先回收本账号到期记录，再检查全部保留记录；不依赖 cron 的清理速率。
export function reclaim(c:Context) {
  const owner=c.principal!.account_id;
  return [
    sql(c.env,`DELETE FROM sessions WHERE session_id IN(SELECT session_id FROM sessions WHERE account_id=?
      AND (terminal_at<=? OR (state IN('pending','accepted') AND expires_at<=?)) LIMIT 200)`,owner,c.now-300,c.now-300),
    sql(c.env,`DELETE FROM idempotency WHERE rowid IN(SELECT i.rowid FROM idempotency i JOIN devices d ON d.device_id=i.principal
      WHERE d.account_id=? AND i.expires_at<=? LIMIT 200)`,owner,c.now)
  ];
}
export function sessionCapacity(c:Context,target:string) {
  return [guard(c.env,"QUOTA_EXCEEDED","(SELECT COUNT(*) FROM sessions WHERE account_id=?)<2000",c.principal!.account_id),
    ...[c.principal!.device_id!,target].map(d=>guard(c.env,"QUOTA_EXCEEDED","(SELECT COUNT(*) FROM sessions WHERE initiator_id=? OR target_id=?)<400",d,d))];
}
export function idempotencyCapacity(c:Context) {
  return [guard(c.env,"QUOTA_EXCEEDED","(SELECT COUNT(*) FROM idempotency WHERE principal=?)<600",c.principal!.device_id!),
    guard(c.env,"QUOTA_EXCEEDED",`(SELECT COUNT(*) FROM idempotency i JOIN devices d ON d.device_id=i.principal WHERE d.account_id=?)<6000`,c.principal!.account_id)];
}
