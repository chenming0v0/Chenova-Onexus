// SPDX-License-Identifier: AGPL-3.0-only
import { canonical, sha } from "./crypto";
import { batch, guard, live, read, sql } from "./db";
import { ApiError, fail } from "./errors";
import { reclaim, idempotencyCapacity } from "./session-capacity";
import { validate } from "./validation";
import type { Candidate, Context, SessionRow } from "./types";
export function expireStatement(c:Context,scope:string,...params:(string|number)[]) {
  return sql(c.env,`UPDATE sessions SET state='expired',revision=revision+1,terminal_at=expires_at,updated_at=?,
    admission_secret=NULL,context_id=NULL,admission_expires_at=NULL,initiator_candidates='[]',target_candidates='[]',initiator_transport_identity=NULL,target_transport_identity=NULL
    WHERE state IN ('pending','accepted') AND expires_at<=? AND (${scope})`,c.now,c.now,...params);
}
export async function session(c:Context,id:string) {
  const device=c.principal!.device_id!;
  const result=await batch<SessionRow>(c.env,[live(c),expireStatement(c,"session_id=? AND (initiator_id=? OR target_id=?)",id,device,device),
    sql(c.env,`SELECT * FROM sessions WHERE session_id=? AND (initiator_id=? OR target_id=?)
      AND (terminal_at IS NULL OR terminal_at>?)`,id,device,device,c.now-300)]);
  if(!result[2].results.length) fail(404,"NOT_FOUND");return result[2].results[0];
}
export function sessionView(s:SessionRow,now:number) {
  const peer=(id:string,key:string,fingerprint:string)=>({device_id:id,identity_key:{algorithm:"Ed25519",public_key:key,fingerprint_sha256:fingerprint}});
  const active=s.state==="accepted"&&s.expires_at>now;
  const coordinating=active&&(s.coordination_expires_at??s.expires_at)>now;
  const sets=["initiator","target"].flatMap(role=>{
    const generation=role==="initiator"?s.initiator_generation:s.target_generation;
    const identity=role==="initiator"?s.initiator_transport_identity:s.target_transport_identity;
    if(!generation||!identity)return [];
    const candidates=JSON.parse(role==="initiator"?s.initiator_candidates:s.target_candidates) as Candidate[];
    return [{device_id:role==="initiator"?s.initiator_id:s.target_id,candidate_generation:generation,transport_identity:JSON.parse(identity),candidates:candidates.filter(x=>x.expires_at>now)}];
  });
  return {...(s.assisted?{authorization_method:"account_device_code"}:{}),session_id:s.session_id,initiator:peer(s.initiator_id,s.initiator_key,s.initiator_fingerprint),target:peer(s.target_id,s.target_key,s.target_fingerprint),
    wire_version:"ornova/0.2",requested_grant:s.requested_grant,state:s.state,revision:s.revision,created_at:s.created_at,expires_at:s.expires_at,
    ...(active?{coordination_expires_at:s.coordination_expires_at??s.expires_at}:{}),
    ...(active&&s.media_lease_max_expires_at!==null?{media_lease:{
      max_expires_at:s.media_lease_max_expires_at,renew_after_seconds:30,
      initiator_expires_at:s.initiator_lease_expires_at,target_expires_at:s.target_lease_expires_at,
      initiator_generation:s.initiator_lease_generation,target_generation:s.target_lease_generation}}:{}),
    ...(coordinating?{candidate_sets:sets}:{}),...(active&&(s.admission_expires_at??0)>now&&s.admission_secret?{admission:{context_id:s.context_id,admission_secret:s.admission_secret,expires_at:s.admission_expires_at}}:{}),
    ...(s.close_reason?{close_reason:s.close_reason}:{})};
}
export function writable(c:Context,s:SessionRow) { if(s.state==="expired"||s.expires_at<=c.now)fail(410,"SESSION_EXPIRED"); }
interface Dedup {body_hash:string;session_id:string}
export async function idempotent(c:Context,input:unknown,id:string,statements:()=>Promise<D1PreparedStatement[]>,allowTerminal=false) {
  const key=c.request.headers.get("Idempotency-Key");validate("ObjectId",key);
  const op=`${c.request.method}:${c.url.pathname}`,owner=c.principal!.device_id!,hash=await sha(canonical(input));
  const lookup=async()=> (await read<Dedup>(c,sql(c.env,"SELECT body_hash,session_id FROM idempotency WHERE principal=? AND operation=? AND key=? AND expires_at>?",owner,op,key!,c.now)))[0];
  const restore=async(old:Dedup)=>{
    if(old.body_hash!==hash)fail(409,"IDEMPOTENCY_CONFLICT");
    try {
      const current=await session(c,old.session_id);if(!allowTerminal)writable(c,current);return current;
    } catch(error) {
      if(error instanceof ApiError&&error.status===404)fail(410,"SESSION_EXPIRED");
      throw error;
    }
  };
  const existing=await lookup();if(existing)return restore(existing);
  try {
    const writes=await statements();
    await batch(c.env,[live(c),sql(c.env,"DELETE FROM idempotency WHERE principal=? AND operation=? AND key=? AND expires_at<=?",owner,op,key!,c.now),
      guard(c.env,"IDEMPOTENCY_CONFLICT","NOT EXISTS(SELECT 1 FROM idempotency WHERE principal=? AND operation=? AND key=?)",owner,op,key!),
      ...reclaim(c),...idempotencyCapacity(c),...writes,sql(c.env,"INSERT INTO idempotency(principal,operation,key,body_hash,session_id,expires_at) VALUES(?,?,?,?,?,?)",owner,op,key!,hash,id,c.now+600)]);
  } catch(error) {
    if(error instanceof ApiError&&["IDEMPOTENCY_CONFLICT","STATE_CONFLICT","NOT_FOUND","SESSION_EXPIRED"].includes(error.code)) {const concurrent=await lookup();if(concurrent)return restore(concurrent);}
    throw error;
  }
  return session(c,id);
}
