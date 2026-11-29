// SPDX-License-Identifier: AGPL-3.0-only
import { batch, guard, live, sql } from "./db";
import { fail, json } from "./errors";
import { session, sessionView, writable } from "./session-store";
import { body } from "./validation";
import type { Context } from "./types";
export const MEDIA_LEASE_SECONDS = 120;
export const MEDIA_MAX_SECONDS = 28800;

export async function renewSessionLease(c:Context,id:string) {
  const input=await body<{expected_grant:"media_session";lease_generation:number}>(c.request,"SessionLeaseRequest");
  const current=await session(c,id);writable(c,current);
  if(current.state!=="accepted"||current.requested_grant!=="media_session"||current.media_lease_max_expires_at===null)fail(409,"STATE_CONFLICT");
  const role=current.initiator_id===c.principal!.device_id?"initiator":"target";
  const other=role==="initiator"?"target":"initiator",generation=input.lease_generation;
  const now=c.now;
  // 列名仅来自服务端角色；同代重放不写入、不延期、不重复发通知。
  await batch(c.env,[live(c),
    guard(c.env,"NOT_FOUND","EXISTS(SELECT 1 FROM sessions WHERE session_id=? AND account_id=? AND (initiator_id=? OR target_id=?))",id,c.principal!.account_id,c.principal!.device_id!,c.principal!.device_id!),
    guard(c.env,"SESSION_EXPIRED","EXISTS(SELECT 1 FROM sessions WHERE session_id=? AND state<>'expired' AND expires_at>? AND media_lease_max_expires_at>?)",id,now,now),
    guard(c.env,"STATE_CONFLICT",`EXISTS(SELECT 1 FROM sessions WHERE session_id=? AND state='accepted' AND requested_grant='media_session'
      AND (${role}_lease_generation=? OR ${role}_lease_generation=?))`,id,generation,generation-1),
    guard(c.env,"STATE_CONFLICT",`(SELECT COUNT(*) FROM devices d JOIN sessions s ON d.device_id IN(s.initiator_id,s.target_id)
      WHERE s.session_id=? AND d.account_id=s.account_id AND d.revoked_at IS NULL
      AND d.public_key=CASE WHEN d.device_id=s.initiator_id THEN s.initiator_key ELSE s.target_key END
      AND EXISTS(SELECT 1 FROM credentials t WHERE t.device_id=d.device_id AND t.account_id=d.account_id AND t.expires_at>?))=2`,id,now),
    sql(c.env,`UPDATE sessions SET ${role}_lease_expires_at=MAX(${role}_lease_expires_at,MIN(?,media_lease_max_expires_at)),
      expires_at=MIN(${other}_lease_expires_at,MAX(${role}_lease_expires_at,MIN(?,media_lease_max_expires_at)),media_lease_max_expires_at),
      ${role}_lease_generation=?,revision=revision+1,updated_at=? WHERE session_id=? AND ${role}_lease_generation=?`,
      now+MEDIA_LEASE_SECONDS,now+MEDIA_LEASE_SECONDS,generation,now,id,generation-1),
    sql(c.env,`UPDATE devices SET polling_until=MAX(polling_until,(SELECT expires_at FROM sessions WHERE session_id=?))
      WHERE device_id IN(SELECT initiator_id FROM sessions WHERE session_id=? UNION SELECT target_id FROM sessions WHERE session_id=?)`,id,id,id)]);
  const latest=await session(c,id);writable(c,latest);
  if(latest.state!=="accepted")fail(409,"STATE_CONFLICT");
  return json(sessionView(latest,c.now));
}

export async function revokeSessionLease(c:Context,id:string) {
  // DELETE 无正文；重复撤销返回当前终态。
  const reader=c.request.body?.getReader();
  if(reader) {
    try { while(true) { const chunk=await reader.read();if(chunk.done)break;if(chunk.value.byteLength)fail(400,"INVALID_REQUEST"); } }
    finally { await reader.cancel(); }
  }
  await session(c,id);
  await batch(c.env,[live(c),
    guard(c.env,"STATE_CONFLICT","EXISTS(SELECT 1 FROM sessions WHERE session_id=? AND requested_grant='media_session')",id),
    sql(c.env,`UPDATE sessions SET state='closed',revision=revision+1,updated_at=?,terminal_at=?,close_reason='user_cancelled',
      admission_secret=NULL,context_id=NULL,admission_expires_at=NULL,initiator_candidates='[]',target_candidates='[]',
      initiator_transport_identity=NULL,target_transport_identity=NULL WHERE session_id=? AND state IN('pending','accepted')`,c.now,c.now,id)]);
  return json(sessionView(await session(c,id),c.now));
}
