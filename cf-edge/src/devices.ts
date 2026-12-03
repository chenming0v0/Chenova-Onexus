// SPDX-License-Identifier: AGPL-3.0-only
import { b64, random, objectId, decode, deviceId, sha, signingInput, proofValid, issueToken, deviceCode, pairingPassword, derive } from "./crypto";
import { sql, batch, guard, instance, live, read } from "./db";
import { body, displayName, pageSize } from "./validation";
import { fail, json } from "./errors";
import { rate } from "./rate";
import { decodeCursor, encodeCursor } from "./cursor";
import type { Context, DeviceRow, IdentityInput } from "./types";
export function deviceView(d: DeviceRow, now: number) {
  const online = d.revoked_at===null && d.lease_expires_at>now;
  return {device_id:d.device_id,device_code:d.device_code,display_name:d.display_name,platform:d.platform,
    identity_key:{algorithm:"Ed25519",public_key:d.public_key,fingerprint_sha256:d.fingerprint},
    online,accepting_sessions:online&&d.listening_until>now,lease_expires_at:d.lease_expires_at,created_at:d.created_at};
}
async function identity(input:{device_id:string;identity_key:IdentityInput}) {
  const raw=decode(input.identity_key.public_key,32);
  if(await deviceId(raw)!==input.device_id) fail(400,"INVALID_REQUEST","设备 ID 与公钥不匹配。");
  return sha(raw);
}
export async function challenge(c: Context) {
  await rate(c,`device-registration:${c.principal!.account_id}`,10,60);
  const input=await body<{device_id:string;identity_key:IdentityInput}>(c.request,"ChallengeRequest");
  await identity(input);
  const server=await instance(c.env),id=objectId(),nonce=b64(random(32)),expires=c.now+60;
  const response={challenge_id:id,nonce,expires_at:expires,server_instance_id:server.instance_id,
    normalized_https_origin:c.url.origin,account_subject:c.principal!.account_id,...input,
    signing_input:signingInput(server.instance_id,c.url.origin,c.principal!.account_id,id,nonce,expires,input.device_id,input.identity_key.public_key)};
  await batch(c.env,[live(c),guard(c.env,"DEVICE_ID_CONFLICT","NOT EXISTS(SELECT 1 FROM devices WHERE device_id=? AND account_id<>?)",input.device_id,c.principal!.account_id),
    guard(c.env,"QUOTA_EXCEEDED","(SELECT COUNT(*) FROM challenges WHERE account_id=? AND expires_at>? AND consumed_at IS NULL)<3",c.principal!.account_id,c.now),
    sql(c.env,"INSERT INTO challenges(challenge_id,account_id,device_id,public_key,response_json,expires_at) VALUES(?,?,?,?,?,?)",id,c.principal!.account_id,input.device_id,input.identity_key.public_key,JSON.stringify(response),expires)]);
  return json(response,201);
}
export function closeDeviceSessions(c: Context,id:string) {
  return sql(c.env,`UPDATE sessions SET state='closed',revision=revision+1,terminal_at=?,updated_at=?,close_reason='device_revoked',
    admission_secret=NULL,context_id=NULL,admission_expires_at=NULL,initiator_candidates='[]',target_candidates='[]',initiator_transport_identity=NULL,target_transport_identity=NULL
    WHERE (initiator_id=? OR target_id=?) AND state IN ('pending','accepted')`,c.now,c.now,id,id);
}
export async function registerDevice(c: Context) {
  await rate(c,`device-registration:${c.principal!.account_id}`,10,60);
  const input=await body<{challenge_id:string;device_id:string;identity_key:IdentityInput;proof:string;display_name:string;platform:string}>(c.request,"RegisterDeviceRequest");
  displayName(input.display_name);const fingerprint=await identity(input);
  const challenges=await read<{response_json:string;expires_at:number;consumed_at:number|null;device_id:string;public_key:string}>(c,sql(c.env,"SELECT * FROM challenges WHERE challenge_id=? AND account_id=?",input.challenge_id,c.principal!.account_id));
  const saved=challenges[0];
  if(!saved||saved.expires_at<=c.now||saved.consumed_at!==null) fail(410,"CHALLENGE_EXPIRED");
  if(saved.device_id!==input.device_id||saved.public_key!==input.identity_key.public_key||JSON.parse(saved.response_json).normalized_https_origin!==c.url.origin) fail(400,"INVALID_REQUEST");
  if(!await proofValid(saved.public_key,input.proof,JSON.parse(saved.response_json).signing_input)) fail(403,"FORBIDDEN","设备签名无效。");
  const token=await issueToken("d1"),expires=c.now+2592000,id=input.device_id,owner=c.principal!.account_id;
  const code=deviceCode(),pairing_password=pairingPassword(),pairing_salt=b64(random(16)),pairing_hash=await derive(pairing_password,pairing_salt);
  const results=await batch<DeviceRow>(c.env,[live(c),
    guard(c.env,"CHALLENGE_EXPIRED","EXISTS(SELECT 1 FROM challenges WHERE challenge_id=? AND consumed_at IS NULL AND expires_at>?)",input.challenge_id,c.now),
    guard(c.env,"DEVICE_ID_CONFLICT","NOT EXISTS(SELECT 1 FROM devices WHERE device_id=? AND (account_id<>? OR public_key<>?))",id,owner,input.identity_key.public_key),
    guard(c.env,"QUOTA_EXCEEDED","EXISTS(SELECT 1 FROM devices WHERE device_id=? AND revoked_at IS NULL) OR (SELECT COUNT(*) FROM devices WHERE account_id=? AND revoked_at IS NULL)<10",id,owner),
    sql(c.env,"SELECT * FROM devices WHERE device_id=?",id),
    sql(c.env,`INSERT INTO devices(device_id,device_code,pairing_salt,pairing_hash,account_id,public_key,fingerprint,display_name,platform,created_at,lease_expires_at) VALUES(?,?,?,?,?,?,?,?,?,?,?)
      ON CONFLICT(device_id) DO UPDATE SET pairing_salt=excluded.pairing_salt,pairing_hash=excluded.pairing_hash,display_name=excluded.display_name,platform=excluded.platform,revoked_at=NULL,
      lease_expires_at=excluded.lease_expires_at,listening_until=0,polling_until=0,last_lease_at=0`,id,code,pairing_salt,pairing_hash,owner,input.identity_key.public_key,fingerprint,input.display_name,input.platform,c.now,c.now),
    sql(c.env,"UPDATE challenges SET consumed_at=? WHERE challenge_id=?",c.now,input.challenge_id),
    sql(c.env,"DELETE FROM credentials WHERE device_id=?",id),closeDeviceSessions(c,id),
    sql(c.env,"INSERT INTO credentials(token_hash,account_id,device_id,expires_at,created_at) VALUES(?,?,?,?,?)",token.hash,owner,id,expires,c.now),
    sql(c.env,"SELECT * FROM devices WHERE device_id=?",id)]);
  return json({device:deviceView(results[10].results[0],c.now),device_token:token.token,pairing_password,expires_at:expires},results[4].results.length?200:201);
}
export async function listDevices(c: Context) {
  const limit=pageSize(c.url),cursor=await decodeCursor(c,"devices");
  const rows=await read<DeviceRow>(c,sql(c.env,`SELECT * FROM devices WHERE account_id=? AND revoked_at IS NULL
    AND (created_at>? OR (created_at=? AND device_id>?)) ORDER BY created_at,device_id LIMIT ?`,c.principal!.account_id,cursor?.time??0,cursor?.time??0,cursor?.position??"",limit+1));
  const more=rows.length>limit;rows.splice(limit);const last=rows.at(-1);
  return json({items:rows.map(r=>deviceView(r,c.now)),...(more&&last?{next_cursor:await encodeCursor(c,"devices",last.device_id,last.created_at)}:{})});
}
export async function getDevice(c:Context,id:string) {
  const rows=await read<DeviceRow>(c,sql(c.env,"SELECT * FROM devices WHERE device_id=? AND account_id=? AND revoked_at IS NULL",id,c.principal!.account_id));
  if(!rows.length) fail(404,"NOT_FOUND");return json(deviceView(rows[0],c.now));
}
export async function updateDevice(c:Context,id:string) {
  const input=await body<{display_name:string;pairing_password?:string}>(c.request,"UpdateDeviceRequest");displayName(input.display_name);
  const statements=[live(c),guard(c.env,"NOT_FOUND","EXISTS(SELECT 1 FROM devices WHERE device_id=? AND account_id=? AND revoked_at IS NULL)",id,c.principal!.account_id)];
  if(input.pairing_password){const salt=b64(random(16)),hash=await derive(input.pairing_password,salt);statements.push(sql(c.env,"UPDATE devices SET display_name=?,pairing_salt=?,pairing_hash=? WHERE device_id=? RETURNING *",input.display_name,salt,hash,id));}
  else statements.push(sql(c.env,"UPDATE devices SET display_name=? WHERE device_id=? RETURNING *",input.display_name,id));
  const result=await batch<DeviceRow>(c.env,statements);
  return json(deviceView(result[2].results[0],c.now));
}
export async function revokeDevice(c:Context,id:string) {
  await batch(c.env,[live(c),guard(c.env,"NOT_FOUND","EXISTS(SELECT 1 FROM devices WHERE device_id=? AND account_id=?)",id,c.principal!.account_id),
    sql(c.env,"UPDATE devices SET revoked_at=COALESCE(revoked_at,?),lease_expires_at=?,listening_until=0,polling_until=0 WHERE device_id=?",c.now,c.now,id),
    sql(c.env,"DELETE FROM credentials WHERE device_id=?",id),closeDeviceSessions(c,id)]);
  return new Response(null,{status:204});
}
export async function lease(c:Context,id:string) {
  if(id!==c.principal!.device_id) fail(404,"NOT_FOUND");
  const input=await body<{accepting_sessions:boolean;listen_window_seconds?:number}>(c.request,"LeaseRequest");
  if(input.accepting_sessions!==(input.listen_window_seconds!==undefined)) fail(400,"INVALID_REQUEST");
  const end=c.now+(input.listen_window_seconds??0);
  const result=await batch<DeviceRow>(c.env,[live(c),guard(c.env,"RATE_LIMITED","EXISTS(SELECT 1 FROM devices WHERE device_id=? AND last_lease_at<=?)",id,c.now-30),
    sql(c.env,`UPDATE devices SET lease_expires_at=?,last_lease_at=?,
      polling_until=CASE WHEN ?=1 THEN MAX(polling_until,CASE WHEN listening_until>? THEN listening_until ELSE ? END) ELSE polling_until END,
      listening_until=CASE WHEN ?=1 THEN CASE WHEN listening_until>? THEN listening_until ELSE ? END ELSE 0 END
      WHERE device_id=? RETURNING *`,c.now+90,c.now,+input.accepting_sessions,c.now,end,+input.accepting_sessions,c.now,end,id)]);
  const d=result[2].results[0];return json({lease_expires_at:d.lease_expires_at,heartbeat_after_seconds:30,...(d.listening_until>c.now?{listening_until:d.listening_until}:{})});
}
