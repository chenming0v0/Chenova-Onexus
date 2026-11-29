// SPDX-License-Identifier: AGPL-3.0-only
import { b64, random, objectId } from "./crypto";
import { sql, guard, batch, live, read } from "./db";
import { body, pageSize } from "./validation";
import { fail, json } from "./errors";
import { rate } from "./rate";
import { decodeCursor, encodeCursor } from "./cursor";
import { expireStatement, session, sessionView, idempotent } from "./session-store";
import { MEDIA_LEASE_SECONDS,MEDIA_MAX_SECONDS } from "./media-lease";
import { sessionCapacity } from "./session-capacity";
import type { Context, DeviceRow, SessionRow, SessionGrant } from "./types";
export async function createSession(c:Context) {
  const input=await body<{target_device_id:string;wire_version:string;requested_grant:SessionGrant}>(c.request,"SessionCreateRequest");
  await rate(c,`create-session:${c.principal!.device_id}`,10,60);
  const self=c.principal!.device_id!,target=input.target_device_id,id=objectId();
  if(self===target)fail(400,"INVALID_REQUEST","目标必须是另一台设备。");
  const visible=await read<DeviceRow>(c,sql(c.env,"SELECT * FROM devices WHERE device_id=? AND account_id=?",target,c.principal!.account_id));
  if(!visible.length)fail(404,"NOT_FOUND");
  const result=await idempotent(c,input,id,async()=>[
    guard(c.env,"NOT_FOUND","EXISTS(SELECT 1 FROM devices WHERE device_id=? AND account_id=?)",target,c.principal!.account_id),
    guard(c.env,"DEVICE_OFFLINE","EXISTS(SELECT 1 FROM devices WHERE device_id=? AND revoked_at IS NULL AND lease_expires_at>? AND listening_until>?)",target,c.now,c.now),
    ...sessionCapacity(c,target),
    ...[self,target].map(d=>guard(c.env,"QUOTA_EXCEEDED","(SELECT COUNT(*) FROM sessions WHERE (initiator_id=? OR target_id=?) AND state='pending' AND expires_at>?)<10",d,d,c.now)),
    sql(c.env,`INSERT INTO sessions(session_id,account_id,initiator_id,target_id,initiator_key,initiator_fingerprint,target_key,target_fingerprint,requested_grant,state,created_at,updated_at,expires_at)
      SELECT ?,a.account_id,a.device_id,b.device_id,a.public_key,a.fingerprint,b.public_key,b.fingerprint,?,'pending',?,?,?
      FROM devices a,devices b WHERE a.device_id=? AND b.device_id=?`,id,input.requested_grant,c.now,c.now,c.now+60,self,target),
    sql(c.env,"UPDATE devices SET polling_until=MAX(polling_until,?) WHERE device_id=?",c.now+120,self)]);
  return json(sessionView(result,c.now),201);
}
export async function getSession(c:Context,id:string) {return json(sessionView(await session(c,id),c.now));}
export async function listSessions(c:Context) {
  const limit=pageSize(c.url),cursor=await decodeCursor(c,"sessions"),self=c.principal!.device_id!;
  const result=await batch<SessionRow>(c.env,[live(c),expireStatement(c,"initiator_id=? OR target_id=?",self,self),
    sql(c.env,`SELECT * FROM sessions WHERE account_id=? AND (initiator_id=? OR target_id=?) AND (terminal_at IS NULL OR terminal_at>?)
      AND (created_at>? OR (created_at=? AND session_id>?)) ORDER BY created_at,session_id LIMIT ?`,c.principal!.account_id,self,self,c.now-300,cursor?.time??0,cursor?.time??0,cursor?.position??"",limit+1)]);
  const rows=result[2].results,more=rows.length>limit;rows.splice(limit);const last=rows.at(-1);
  return json({items:rows.map(s=>sessionView(s,c.now)),...(more&&last?{next_cursor:await encodeCursor(c,"sessions",last.session_id,last.created_at)}:{})});
}
export async function decision(c:Context,id:string,accept:boolean) {
  const input=await body<{expected_revision:number;expected_grant?:SessionGrant}>(c.request,accept?"SessionAcceptRequest":"SessionDecisionRequest");
  const result=await idempotent(c,input,id,async()=>{
  const current=await session(c,id);
  if(current.target_id!==c.principal!.device_id)fail(403,"FORBIDDEN","只有目标设备可以批准或拒绝。");
  const now=c.now;
  const statements=[guard(c.env,"SESSION_EXPIRED","EXISTS(SELECT 1 FROM sessions WHERE session_id=? AND expires_at>? AND state<>'expired')",id,now),
    guard(c.env,"STATE_CONFLICT","EXISTS(SELECT 1 FROM sessions WHERE session_id=? AND state='pending' AND revision=?)",id,input.expected_revision)];
  // 在同一批准事务中核对权限；省略字段的旧客户端只可批准诊断。
  if(accept)statements.push(guard(c.env,"STATE_CONFLICT","EXISTS(SELECT 1 FROM sessions WHERE session_id=? AND requested_grant=?)",id,input.expected_grant??"diagnostic_echo"),
    sql(c.env,`UPDATE sessions SET state='accepted',revision=revision+1,updated_at=?,expires_at=?,
    context_id=?,admission_secret=?,admission_expires_at=?,coordination_expires_at=?,
    media_lease_max_expires_at=CASE WHEN requested_grant='media_session' THEN ? END,
    initiator_lease_expires_at=CASE WHEN requested_grant='media_session' THEN ? END,
    target_lease_expires_at=CASE WHEN requested_grant='media_session' THEN ? END
    WHERE session_id=?`,now,now+120,objectId(),b64(random(32)),now+60,now+120,now+MEDIA_MAX_SECONDS,now+MEDIA_LEASE_SECONDS,now+MEDIA_LEASE_SECONDS,id),
    sql(c.env,"UPDATE devices SET polling_until=MAX(polling_until,?) WHERE device_id IN(?,?)",now+120,current.initiator_id,current.target_id));
  else statements.push(sql(c.env,"UPDATE sessions SET state='rejected',revision=revision+1,updated_at=?,terminal_at=? WHERE session_id=?",now,now,id));
  return statements;
  });
  return json(sessionView(result,c.now));
}
export async function closeSession(c:Context,id:string) {
  const input=await body<{reason:string}>(c.request,"CloseSessionRequest");
  return json(sessionView(await idempotent(c,input,id,async()=>{await session(c,id);return [sql(c.env,`UPDATE sessions SET state='closed',revision=revision+1,
    updated_at=?,terminal_at=?,close_reason=?,admission_secret=NULL,context_id=NULL,admission_expires_at=NULL,
    initiator_candidates='[]',target_candidates='[]',initiator_transport_identity=NULL,target_transport_identity=NULL WHERE session_id=? AND state IN('pending','accepted')`,c.now,c.now,input.reason,id)];},true),c.now));
}
