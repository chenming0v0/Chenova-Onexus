// SPDX-License-Identifier: AGPL-3.0-only
import { canonical, sha, decode } from "./crypto";
import { batch, guard, live, sql } from "./db";
import { fail, json } from "./errors";
import { body } from "./validation";
import { session, writable } from "./session-store";
import type { Candidate, DeviceTransportIdentity, Context, SessionRow } from "./types";
export async function publishCandidates(c:Context,id:string) {
  const input=await body<{candidate_generation:number;candidates:Candidate[];transport_identity:DeviceTransportIdentity}>(c.request,"PublishCandidatesRequest");
  const identity=input.transport_identity,der=decode(identity.root_certificate_der);
  const device=c.principal!.device_id!;
  if(der.length<1||der.length>2048||await sha(der)!==identity.root_certificate_sha256||
    identity.server_name!==`d-${device.slice(0,32)}.${device.slice(32)}.devices.ornova.invalid`)fail(400,"INVALID_REQUEST");
  const current=await session(c,id);writable(c,current);
  if(current.state!=="accepted")fail(409,"STATE_CONFLICT");
  const coordination=current.coordination_expires_at??current.expires_at;
  if(coordination<=c.now)fail(410,"SESSION_EXPIRED");
  const role=current.initiator_id===c.principal!.device_id?"initiator":"target";
  const hash=await sha(canonical(input)),generation=input.candidate_generation;
  const receipt=(s:SessionRow)=>({session_id:id,candidate_generation:generation,session_revision:role==="initiator"?s.initiator_receipt:s.target_receipt});
  if(current[`${role}_generation`]===generation) {
    if(current[`${role}_body_hash`]!==hash)fail(409,"STATE_CONFLICT");
    return json(receipt(current));
  }
  if(generation<current[`${role}_generation`])fail(409,"STATE_CONFLICT");
  if(input.candidates.some(x=>x.expires_at<=c.now||x.expires_at>Math.min(c.now+60,current.expires_at,coordination)))fail(400,"INVALID_REQUEST","候选有效期超出协调窗口。");
  // 动态列名只来自服务端选定的两种角色；所有客户端数据使用绑定参数。
  const limitKey=`candidates:${c.principal!.device_id}`;
  await batch(c.env,[live(c),
    guard(c.env,"SESSION_EXPIRED","EXISTS(SELECT 1 FROM sessions WHERE session_id=? AND expires_at>? AND COALESCE(coordination_expires_at,expires_at)>? AND state<>'expired')",id,c.now,c.now),
    guard(c.env,"STATE_CONFLICT",`EXISTS(SELECT 1 FROM sessions WHERE session_id=? AND state='accepted' AND
      (${role}_generation<? OR (${role}_generation=? AND ${role}_body_hash=?)))`,id,generation,generation,hash),
    guard(c.env,"RATE_LIMITED",`EXISTS(SELECT 1 FROM sessions WHERE session_id=? AND ${role}_generation=?) OR
      NOT EXISTS(SELECT 1 FROM rate_limits WHERE key=? AND resets_at>?)`,id,generation,limitKey,c.now),
    sql(c.env,`INSERT INTO rate_limits(key,count,resets_at) SELECT ?,1,? FROM sessions WHERE session_id=? AND ${role}_generation<?
      ON CONFLICT(key) DO UPDATE SET resets_at=excluded.resets_at`,limitKey,c.now+2,id,generation),
    sql(c.env,`UPDATE sessions SET ${role}_generation=?,${role}_body_hash=?,${role}_candidates=?,${role}_transport_identity=?,${role}_receipt=revision+1,
      revision=revision+1,updated_at=? WHERE session_id=? AND ${role}_generation<?`,generation,hash,JSON.stringify(input.candidates),JSON.stringify(identity),c.now,id,generation)]);
  const latest=await session(c,id);writable(c,latest);
  if(latest.state!=="accepted"||latest[`${role}_generation`]!==generation)fail(409,"STATE_CONFLICT");return json(receipt(latest));
}
