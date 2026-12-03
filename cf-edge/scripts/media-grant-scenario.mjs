// SPDX-License-Identifier: AGPL-3.0-only
import assert from "node:assert/strict";
import { Buffer } from "node:buffer";
import { transportIdentity } from "./transport-fixture.mjs";
const id=()=>Buffer.from(crypto.getRandomValues(new Uint8Array(16))).toString("hex");
// 两后端共享真实 API 场景；夹具只调整隔离数据库的时间和限频，不制造批准结果。
export async function mediaGrantScenario(call,fixture) {
  assert.equal(typeof fixture,"function","媒体期限验收需要隔离数据库夹具");
  const accounts=[],devices=[];
  const request=async(method,path,token,body,status=200,key)=>{
    const result=await call(method,path,token,body,key);
    assert.equal(result.status,status,`${method} ${path}: ${result.value?.error?.code||result.status}`);
    return result.value;
  };
  const post=(path,d,body,status=200,key=id())=>request("POST",path,d.token,body,status,key);
  async function account() {
    const username=`media_${id().slice(0,18)}`,password=`Strong-${id()}`;
    await request("POST","/v0/auth/register",undefined,{username,password},201);
    const value=await request("POST","/v0/auth/login",undefined,{username,password});
    const a={token:value.access_token,username,password};accounts.push(a);return a;
  }
  async function enroll(owner,previous) {
    const keys=previous?.keys??await crypto.subtle.generateKey("Ed25519",true,["sign","verify"]);
    const raw=new Uint8Array(await crypto.subtle.exportKey("raw",keys.publicKey));
    const device_id=Buffer.from(await crypto.subtle.digest("SHA-256",Buffer.concat([Buffer.from("ornova/device/v0\0"),raw]))).toString("hex");
    const identity_key={algorithm:"Ed25519",public_key:Buffer.from(raw).toString("base64url")};
    const challenge=await post("/v0/device_challenges",owner,{device_id,identity_key},201);
    const input={challenge_id:challenge.challenge_id,device_id,identity_key,display_name:"媒体授权云端验收",platform:"windows"};
    const proof=Buffer.from(await crypto.subtle.sign("Ed25519",keys.privateKey,Buffer.from(challenge.signing_input,"base64url"))).toString("base64url");
    if(!previous)await post("/v0/devices",owner,{...input,proof:Buffer.alloc(64).toString("base64url")},403);
    const registered=await post("/v0/devices",owner,{...input,proof},previous?200:201);
    const d={id:device_id,code:registered.device.device_code,pairing_password:registered.pairing_password,token:registered.device_token,keys,owner};devices.push(d);return d;
  }
  const clean=(s,grant,state)=>{
    assert.equal(s.requested_grant,grant);assert.equal(s.state,state);
    if(state==="accepted")assert.ok(s.admission);else assert.equal(s.admission,undefined);
    if(state!=="accepted")assert.equal(s.candidate_sets,undefined);
  };
  const path=s=>`/v0/sessions/${s.session_id}`;
  const candidate=d=>({candidate_generation:1,transport_identity:transportIdentity(d.id),candidates:[{kind:"host",transport:"udp",address:"192.0.2.10",port:40000,expires_at:Math.floor(Date.now()/1000)+45}]});
  try {
    await fixture("rates");
    const owner=await account(),foreignOwner=await account();
    const source=await enroll(owner),target=await enroll(owner);
    await fixture("rates");
    const third=await enroll(owner),foreign=await enroll(foreignOwner);
    await request("PUT",`/v0/devices/${target.id}/lease`,target.token,{accepting_sessions:true,listen_window_seconds:120});
    const input={target_device_code:target.code,pairing_password:target.pairing_password,wire_version:"ornova/0.2",requested_grant:"media_session"};
    const create=(grant="media_session",key=id())=>post("/v0/sessions",source,{...input,requested_grant:grant},201,key);
    await fixture("rates");
    for(const requested_grant of ["unknown","MediaSession","",null,["media_session"],"diagnostic_echo,media_session"]) {
      assert.equal((await post("/v0/sessions",source,{...input,requested_grant},400)).error.code,"INVALID_REQUEST");
    }
    const missing={...input};delete missing.requested_grant;
    await post("/v0/sessions",source,missing,400);
    await post("/v0/sessions",foreign,{...input,pairing_password:"Wrong-Pair.42"},401);
    await fixture("rates");
    const createKey=id(),media=await create("media_session",createKey),mediaPath=path(media);
    clean(media,"media_session","accepted");assert.ok(media.admission);
    assert.equal((await create("media_session",createKey)).session_id,media.session_id);
    assert.equal((await post("/v0/sessions",source,{...input,requested_grant:"diagnostic_echo"},409,createKey)).error.code,"IDEMPOTENCY_CONFLICT");
    const before=await request("GET","/v0/mailbox",target.token);
    assert.equal(before.items.find(e=>e.session_id===media.session_id).requested_grant,"media_session");
    for(const d of [third,foreign])await request("GET",mediaPath,d.token,undefined,404);
    await post(`${mediaPath}/accept`,owner,{expected_revision:1,expected_grant:"media_session"},403);
    await post(`${mediaPath}/accept`,source,{expected_revision:1,expected_grant:"media_session"},403);
    await post(`${mediaPath}/accept`,third,{expected_revision:1,expected_grant:"media_session"},404);
    await post(`${mediaPath}/accept`,target,{expected_revision:1},200);
    for(const body of [{expected_revision:1,expected_grant:"diagnostic_echo"},{expected_revision:2,expected_grant:"media_session"}]) {
      assert.equal((await post(`${mediaPath}/accept`,target,body,409)).error.code,"STATE_CONFLICT");
    }
    await post(`${mediaPath}/accept`,target,{expected_revision:1,expected_grant:"unknown"},400);
    const stillAccepted=await request("GET",mediaPath,source.token);
    clean(stillAccepted,"media_session","accepted");assert.equal(stillAccepted.revision,1);
    const acceptKey=id(),decision={expected_revision:1,expected_grant:"media_session"};
    const accepted=await post(`${mediaPath}/accept`,target,decision,200,acceptKey);
    assert.equal(accepted.requested_grant,"media_session");assert.equal(accepted.state,"accepted");assert.ok(accepted.admission);
    assert.equal(accepted.expires_at-accepted.admission.expires_at,60);
    assert.deepEqual(await request("GET",mediaPath,source.token),accepted);
    assert.deepEqual((await post(`${mediaPath}/accept`,target,decision,200,acceptKey)).admission,accepted.admission);
    await post(`${mediaPath}/accept`,target,{...decision,expected_grant:"diagnostic_echo"},409,acceptKey);
    await fixture("rates");
    for(const d of [source,target])await request("PUT",`${mediaPath}/candidates`,d.token,candidate(d));
    const snapshot=await request("GET",mediaPath,source.token);
    assert.equal(snapshot.requested_grant,"media_session");assert.equal(snapshot.candidate_sets.length,2);
    assert.deepEqual(await request("GET",mediaPath,target.token),snapshot);
    const delta=await request("GET",`/v0/mailbox?cursor=${before.next_cursor}`,target.token);
    const updates=delta.items.filter(e=>e.session_id===media.session_id);
    assert.ok(updates.some(e=>e.event_type==="candidates_updated"));
    assert.ok(updates.every(e=>e.requested_grant==="media_session"));
    const diagnostic=await create("diagnostic_echo"),diagnosticPath=path(diagnostic);
    await post(`${diagnosticPath}/accept`,target,decision,409);
    const oldAccepted=await post(`${diagnosticPath}/accept`,target,{expected_revision:1});
    assert.equal(oldAccepted.requested_grant,"diagnostic_echo");assert.equal(oldAccepted.state,"accepted");assert.ok(oldAccepted.admission);
    await post(`${diagnosticPath}/accept`,target,{expected_revision:2,expected_grant:"media_session"},409);
    await request("PUT",`${diagnosticPath}/candidates`,source.token,{...candidate(source),requested_grant:"media_session"},400);
    await post(`${diagnosticPath}/close`,source,{reason:"user_cancelled",requested_grant:"media_session"},400);
    assert.equal((await request("GET",diagnosticPath,target.token)).requested_grant,"diagnostic_echo");
    // 分页同时包含媒体和诊断，翻页不能重新推导或覆盖权限。
    const collected=[];let cursor;
    do {
      const page=await request("GET",`/v0/sessions?limit=1${cursor?`&cursor=${cursor}`:""}`,source.token);
      collected.push(...page.items);cursor=page.next_cursor;
    } while(cursor);
    assert.equal(collected.find(s=>s.session_id===media.session_id).requested_grant,"media_session");
    assert.equal(collected.find(s=>s.session_id===diagnostic.session_id).requested_grant,"diagnostic_echo");
    const closeKey=id();
    clean(await post(`${mediaPath}/close`,source,{reason:"user_cancelled"},200,closeKey),"media_session","closed");
    clean(await post(`${mediaPath}/accept`,target,decision,200,acceptKey),"media_session","closed");
    clean(await create("media_session",createKey),"media_session","closed");
    await request("PUT",`${mediaPath}/candidates`,source.token,candidate(source),409);
    await fixture("clean",media.session_id);
    await fixture("rates");
    const closedDelta=await request("GET",`/v0/mailbox?cursor=${delta.next_cursor}`,target.token);
    assert.ok(closedDelta.items.some(e=>e.session_id===media.session_id&&e.event_type==="session_closed"&&e.requested_grant==="media_session"));
    const rejected=await create();
    await post(`${path(rejected)}/reject`,target,{expected_revision:1},409);
    clean(await request("GET",path(rejected),source.token),"media_session","accepted");
    await post(`${path(rejected)}/close`,source,{reason:"user_cancelled"});
    await fixture("clean",rejected.session_id);
    const expiring=await create(),expiryKey=id();
    await post(`${path(expiring)}/accept`,target,decision,200,expiryKey);
    await request("PUT",`${path(expiring)}/candidates`,source.token,candidate(source));
    await fixture("admission",expiring.session_id);
    const admissionExpired=await request("GET",path(expiring),target.token);
    assert.equal(admissionExpired.requested_grant,"media_session");assert.equal(admissionExpired.admission,undefined);assert.equal(admissionExpired.state,"accepted");
    assert.equal((await post(`${path(expiring)}/accept`,target,decision,200,expiryKey)).admission,undefined);
    await fixture("expiry",expiring.session_id);
    clean(await request("GET",path(expiring),source.token),"media_session","expired");
    await post(`${path(expiring)}/accept`,target,decision,410,expiryKey);
    await request("PUT",`${path(expiring)}/candidates`,source.token,candidate(source),410);
    await fixture("clean",expiring.session_id);
    const pendingExpiry=await create();await fixture("expiry",pendingExpiry.session_id);
    clean(await request("GET",path(pendingExpiry),target.token),"media_session","expired");
    await fixture("rates");
    const rotated=await create();await post(`${path(rotated)}/accept`,target,decision);
    await request("PUT",`${path(rotated)}/candidates`,source.token,candidate(source));
    const newSource=await enroll(owner,source);
    await request("GET",path(rotated),source.token,undefined,401);
    const rotation=await request("GET",path(rotated),target.token);clean(rotation,"media_session","closed");assert.equal(rotation.close_reason,"device_revoked");
    await fixture("clean",rotated.session_id);
    await fixture("rates");
    const revoked=await post("/v0/sessions",newSource,input,201),revokeKey=id();
    await post(`${path(revoked)}/accept`,target,decision,200,revokeKey);
    await request("PUT",`${path(revoked)}/candidates`,newSource.token,candidate(newSource));
    // logout 契约只撤销账号会话；另一账号令牌显式注销设备才撤销设备授权。
    const remaining=await request("POST","/v0/auth/login",undefined,{username:owner.username,password:owner.password});
    await post("/v0/auth/logout",owner,undefined,204);
    await request("GET","/v0/account",owner.token,undefined,401);
    assert.equal((await request("GET",path(revoked),newSource.token)).state,"accepted");
    owner.token=remaining.access_token;
    await request("DELETE",`/v0/devices/${target.id}`,owner.token,undefined,204);
    await post(`${path(revoked)}/accept`,target,decision,401,revokeKey);
    await request("GET",path(revoked),target.token,undefined,401);
    const terminal=await request("GET",path(revoked),newSource.token);clean(terminal,"media_session","closed");assert.equal(terminal.close_reason,"device_revoked");
    await request("PUT",`${path(revoked)}/candidates`,newSource.token,candidate(newSource),409);
    await fixture("clean",revoked.session_id);
    await fixture("rates");
    const mail=await request("GET","/v0/mailbox?limit=50",newSource.token);
    for(const [s,type] of [[rejected,"session_closed"],[expiring,"session_expired"],[revoked,"session_closed"]]) {
      assert.ok(mail.items.some(e=>e.session_id===s.session_id&&e.event_type===type&&e.requested_grant==="media_session"));
    }
  } finally {
    await fixture("rates");
    for(const d of devices)await call("DELETE",`/v0/devices/${d.id}`,d.owner.token).catch(()=>{});
    for(const a of accounts)await call("POST","/v0/auth/logout",a.token).catch(()=>{});
  }
}
