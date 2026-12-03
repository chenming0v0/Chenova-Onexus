// SPDX-License-Identifier: AGPL-3.0-only
import { b64, random, objectId, checkPassword } from "./crypto";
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
  const input=await body<{target_device_id?:string;target_device_code?:string;pairing_password?:string;wire_version:string;requested_grant:SessionGrant}>(c.request,"SessionCreateRequest");
  await rate(c,`create-session:${c.principal!.device_id}`,10,60);
  const self=c.principal!.device_id!,id=objectId(),byId=!!input.target_device_id,byCode=!!input.target_device_code;
  if(byId===byCode)fail(400,"INVALID_REQUEST");
  const visible=await read<DeviceRow>(c,byId
    ?sql(c.env,"SELECT * FROM devices WHERE device_id=? AND account_id=? AND revoked_at IS NULL",input.target_device_id!,c.principal!.account_id)
    :sql(c.env,"SELECT * FROM devices WHERE device_code=? AND revoked_at IS NULL",input.target_device_code!));
  const targetRow=visible[0];
  if(byId&&!targetRow)fail(404,"NOT_FOUND");
  if(!targetRow){await checkPassword(input.pairing_password||"",b64(new Uint8Array(16)),b64(new Uint8Array(32)));fail(401,"INVALID_CREDENTIALS","设备码或配对码错误。");}
  const needsPairing=targetRow.account_id!==c.principal!.account_id;
  if(needsPairing){
    const verified=await checkPassword(input.pairing_password||"",targetRow.pairing_salt||b64(new Uint8Array(16)),targetRow.pairing_hash||b64(new Uint8Array(32)));
    if(!targetRow.pairing_hash||!verified)fail(401,"INVALID_CREDENTIALS","设备码或配对码错误。");
  }
  const target=targetRow.device_id;
  if(self===target)fail(400,"INVALID_REQUEST","目标必须是另一台设备。");
  const context=objectId(),admission=b64(random(32));
  const authorization=needsPairing
    ?guard(c.env,"STATE_CONFLICT","EXISTS(SELECT 1 FROM devices WHERE device_id=? AND device_code=? AND pairing_hash=? AND account_id=?)",target,input.target_device_code!,targetRow.pairing_hash!,targetRow.account_id)
    :guard(c.env,"STATE_CONFLICT","EXISTS(SELECT 1 FROM devices WHERE device_id=? AND account_id=?)",target,targetRow.account_id);
  const result=await idempotent(c,input,id,async()=>[
    authorization,
    guard(c.env,"DEVICE_OFFLINE","EXISTS(SELECT 1 FROM devices WHERE device_id=? AND revoked_at IS NULL AND lease_expires_at>? AND listening_until>?)",target,c.now,c.now),
    ...sessionCapacity(c,target),
    ...[self,target].map(d=>guard(c.env,"QUOTA_EXCEEDED","(SELECT COUNT(*) FROM sessions WHERE (initiator_id=? OR target_id=?) AND state='pending' AND expires_at>?)<10",d,d,c.now)),
    sql(c.env,`INSERT INTO sessions(session_id,account_id,initiator_id,target_id,initiator_key,initiator_fingerprint,target_key,target_fingerprint,requested_grant,state,revision,created_at,updated_at,expires_at,context_id,admission_secret,admission_expires_at,coordination_expires_at,media_lease_max_expires_at,initiator_lease_expires_at,target_lease_expires_at)
      SELECT ?,a.account_id,a.device_id,b.device_id,a.public_key,a.fingerprint,b.public_key,b.fingerprint,?,'accepted',1,?,?,?,?,?,?,?,?,?,?
      FROM devices a,devices b WHERE a.device_id=? AND b.device_id=? AND a.account_id=?`,id,input.requested_grant,c.now,c.now,c.now+120,context,admission,c.now+60,c.now+120,input.requested_grant==="media_session"?c.now+MEDIA_MAX_SECONDS:null,input.requested_grant==="media_session"?c.now+MEDIA_LEASE_SECONDS:null,input.requested_grant==="media_session"?c.now+MEDIA_LEASE_SECONDS:null,self,target,c.principal!.account_id),
    sql(c.env,"UPDATE devices SET polling_until=MAX(polling_until,?) WHERE device_id IN(?,?)",c.now+120,self,target)]);
  return json(sessionView(result,c.now),201);
}
export async function getSession(c:Context,id:string) {return json(sessionView(await session(c,id),c.now));}
export async function listSessions(c:Context) {
  const limit=pageSize(c.url),cursor=await decodeCursor(c,"sessions"),self=c.principal!.device_id!;
  const result=await batch<SessionRow>(c.env,[live(c),expireStatement(c,"initiator_id=? OR target_id=?",self,self),
    sql(c.env,`SELECT * FROM sessions WHERE (initiator_id=? OR target_id=?) AND (terminal_at IS NULL OR terminal_at>?)
      AND (created_at>? OR (created_at=? AND session_id>?)) ORDER BY created_at,session_id LIMIT ?`,self,self,c.now-300,cursor?.time??0,cursor?.time??0,cursor?.position??"",limit+1)]);
  const rows=result[2].results,more=rows.length>limit;rows.splice(limit);const last=rows.at(-1);
  return json({items:rows.map(s=>sessionView(s,c.now)),...(more&&last?{next_cursor:await encodeCursor(c,"sessions",last.session_id,last.created_at)}:{})});
}
export async function decision(c:Context,id:string,accept:boolean) {
  const input=await body<{expected_revision:number;expected_grant?:SessionGrant}>(c.request,accept?"SessionAcceptRequest":"SessionDecisionRequest");
  const result=await idempotent(c,input,id,async()=>{
  const current=await session(c,id);
  if(current.target_id!==c.principal!.device_id)fail(403,"FORBIDDEN","只有目标设备可以批准或拒绝。");
  if(accept&&current.state==="accepted"){
    if(current.revision!==input.expected_revision||(input.expected_grant&&input.expected_grant!==current.requested_grant))fail(409,"STATE_CONFLICT");
    return [];
  }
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
