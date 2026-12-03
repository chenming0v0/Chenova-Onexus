// SPDX-License-Identifier: AGPL-3.0-only
import assert from "node:assert/strict";
import { Buffer } from "node:buffer";
import { transportIdentity } from "./transport-fixture.mjs";
const id=()=>Buffer.from(crypto.getRandomValues(new Uint8Array(16))).toString("hex");
// 同一场景分别经真实Rust HTTPS和workerd/D1执行；夹具只推进数据库期限。
export async function mediaLeaseScenario(call,fixture) {
  const request=async(method,path,token,body,status=200,key)=>{
    const result=await call(method,path,token,body,key);
    assert.equal(result.status,status,`${method} ${path}: ${result.value?.error?.code||result.status}`);
    return result.value;
  };
  const post=(path,d,body,status=200,key=id())=>request("POST",path,d.token,body,status,key);
  const path=s=>`/v0/sessions/${s.session_id}`;
  const renew=(s,d,g,status=200)=>request("PUT",`${path(s)}/lease`,d.token,{expected_grant:"media_session",lease_generation:g},status);
  const revoke=(s,d,status=200)=>request("DELETE",`${path(s)}/lease`,d.token,undefined,status);
  const snapshot=(s,d)=>request("GET",path(s),d.token);
  const active=s=>{
    assert.equal(s.state,"accepted");assert.equal(s.requested_grant,"media_session");
    assert.equal(s.expires_at,Math.min(s.media_lease.initiator_expires_at,s.media_lease.target_expires_at,s.media_lease.max_expires_at));
    assert.equal(s.media_lease.renew_after_seconds,30);
  };
  const terminal=(s,state)=>{
    assert.equal(s.state,state);
    for(const key of ["media_lease","admission","candidate_sets","coordination_expires_at"])assert.equal(s[key],undefined);
  };
  async function account() {
    const username=`lease_${id().slice(0,18)}`,password=`Strong-${id()}`;
    await request("POST","/v0/auth/register",undefined,{username,password},201);
    return {token:(await request("POST","/v0/auth/login",undefined,{username,password})).access_token};
  }
  async function enroll(owner,previous) {
    const keys=previous?.keys??await crypto.subtle.generateKey("Ed25519",true,["sign","verify"]);
    const raw=new Uint8Array(await crypto.subtle.exportKey("raw",keys.publicKey));
    const device_id=Buffer.from(await crypto.subtle.digest("SHA-256",Buffer.concat([Buffer.from("ornova/device/v0\0"),raw]))).toString("hex");
    const identity_key={algorithm:"Ed25519",public_key:Buffer.from(raw).toString("base64url")};
    const challenge=await post("/v0/device_challenges",owner,{device_id,identity_key},201);
    const proof=Buffer.from(await crypto.subtle.sign("Ed25519",keys.privateKey,Buffer.from(challenge.signing_input,"base64url"))).toString("base64url");
    const value=await post("/v0/devices",owner,{device_id,identity_key,challenge_id:challenge.challenge_id,proof,display_name:"媒体续租云端验收",platform:"windows"},previous?200:201);
    return {id:device_id,code:value.device.device_code,pairing_password:value.pairing_password,token:value.device_token,keys};
  }
  await fixture("rates");
  const owner=await account(),outsider=await account();
  const source=await enroll(owner),target=await enroll(owner);
  await fixture("rates");
  const third=await enroll(owner),foreign=await enroll(outsider);
  await request("PUT",`/v0/devices/${target.id}/lease`,target.token,{accepting_sessions:true,listen_window_seconds:120});
  const create=(grant="media_session")=>post("/v0/sessions",source,{target_device_code:target.code,pairing_password:target.pairing_password,wire_version:"ornova/0.2",requested_grant:grant},201);
  const accept=(s)=>post(`${path(s)}/accept`,target,{expected_revision:1,expected_grant:"media_session"});
  // 凭据有效后即建立媒体会话，双方租约续期不改变固定协调窗口。
  const bootstrap=await create(),bootAccepted=await accept(bootstrap);
  await request("PUT",`${path(bootstrap)}/candidates`,source.token,{candidate_generation:1,transport_identity:transportIdentity(source.id),candidates:[]});
  const bootBefore=await snapshot(bootstrap,target);
  await renew(bootstrap,source,1);
  const bootRenewed=await renew(bootstrap,target,1);
  assert.deepEqual(bootRenewed.admission,bootAccepted.admission);
  assert.deepEqual(bootRenewed.candidate_sets,bootBefore.candidate_sets);
  assert.equal(bootRenewed.coordination_expires_at,bootAccepted.coordination_expires_at);
  terminal(await revoke(bootstrap,source),"closed");
  await fixture("rates");
  const s=await create();
  active(await snapshot(s,source));
  await accept(s);
  for(const d of [third,foreign]) {await renew(s,d,1,404);await revoke(s,d,404);}
  await renew(s,owner,1,403);await revoke(s,owner,403);
  for(const input of [{lease_generation:1},{expected_grant:"diagnostic_echo",lease_generation:1},{expected_grant:"media_session",lease_generation:0},{expected_grant:"media_session",lease_generation:1,expires_at:9999999999}]) {
    await request("PUT",`${path(s)}/lease`,source.token,input,400);
  }
  await fixture("rates");
  const accepted=await accept(s);active(accepted);
  assert.equal(accepted.media_lease.max_expires_at-accepted.expires_at,28800-120);
  assert.equal(accepted.coordination_expires_at,accepted.expires_at);
  assert.equal(accepted.admission.expires_at+60,accepted.expires_at);
  assert.equal(accepted.media_lease.initiator_generation,0);assert.equal(accepted.media_lease.target_generation,0);
  const mailbox=await request("GET","/v0/mailbox",target.token);
  // 模拟原候选/准入窗口结束、双方仍有30秒有效租约。业务批准仍由真实API完成。
  await fixture("age",s.session_id);
  const aged=await snapshot(s,source),originalExpiry=aged.expires_at;
  assert.ok(aged.coordination_expires_at<Math.floor(Date.now()/1000));
  const a=await renew(s,source,1);active(a);
  assert.equal(a.expires_at,originalExpiry);assert.ok(a.media_lease.initiator_expires_at>originalExpiry);
  const b=await renew(s,target,1);active(b);assert.ok(b.expires_at>originalExpiry);
  assert.equal(b.coordination_expires_at,aged.coordination_expires_at);assert.equal(b.media_lease.max_expires_at,accepted.media_lease.max_expires_at);
  assert.equal(b.admission,undefined);assert.equal(b.candidate_sets,undefined);
  assert.deepEqual(await snapshot(s,source),b);assert.deepEqual(await renew(s,source,1),b);
  await renew(s,source,3,409);
  const concurrent=await Promise.all([renew(s,source,2),renew(s,source,2)]);
  assert.equal(concurrent[0].revision,b.revision+1);assert.equal(concurrent[1].revision,b.revision+1);
  await renew(s,source,1,409);
  const both=await Promise.all([renew(s,source,3),renew(s,target,2)]);both.forEach(active);
  const after=await snapshot(s,source);active(after);
  assert.equal(after.media_lease.initiator_generation,3);assert.equal(after.media_lease.target_generation,2);
  assert.equal(after.revision,b.revision+3);
  const candidate={candidate_generation:1,transport_identity:transportIdentity(source.id),candidates:[]};
  await request("PUT",`${path(s)}/candidates`,source.token,candidate,410);
  await fixture("rates");
  const delta=await request("GET",`/v0/mailbox?cursor=${mailbox.next_cursor}`,target.token);
  const notices=delta.items.filter(e=>e.session_id===s.session_id&&e.event_type==="session_lease_renewed");
  assert.equal(notices.length,5);assert.ok(notices.every(e=>e.requested_grant==="media_session"));
  assert.ok(delta.polling_until>=after.expires_at);
  // 单端停止后有效期限仍受其最后确认约束；过期不能用新代数复活。
  await fixture("stalled",s.session_id);
  terminal(await snapshot(s,source),"expired");await renew(s,source,4,410);await renew(s,target,3,410);
  const rebuilt=await create();assert.notEqual(rebuilt.session_id,s.session_id);
  await accept(rebuilt);
  await fixture("cap",rebuilt.session_id);
  const capped=await renew(rebuilt,source,1);active(capped);
  assert.equal(capped.media_lease.initiator_expires_at,capped.media_lease.max_expires_at);
  assert.equal((await renew(rebuilt,target,1)).expires_at,capped.media_lease.max_expires_at);
  await fixture("expiry",rebuilt.session_id);await renew(rebuilt,source,2,410);
  await fixture("rates");
  const diagnostic=await create("diagnostic_echo");
  const diag=await post(`${path(diagnostic)}/accept`,target,{expected_revision:1});
  assert.equal(diag.media_lease,undefined);await renew(diagnostic,source,1,409);await revoke(diagnostic,source,409);
  const unchanged=await snapshot(diagnostic,source);
  assert.equal(unchanged.revision,diag.revision);assert.equal(unchanged.expires_at,diag.expires_at);assert.equal(unchanged.requested_grant,"diagnostic_echo");
  const pendingRevoke=await create();terminal(await revoke(pendingRevoke,target),"closed");await acceptClosed(pendingRevoke);
  async function acceptClosed(closed) {await post(`${path(closed)}/accept`,target,{expected_revision:1,expected_grant:"media_session"},409);}
  const denied=await create();await post(`${path(denied)}/reject`,target,{expected_revision:1},409);await renew(denied,source,1);
  const revoked=await create();await accept(revoked);await renew(revoked,source,1);
  const closed=await revoke(revoked,target);terminal(closed,"closed");assert.equal(closed.close_reason,"user_cancelled");
  assert.deepEqual(await revoke(revoked,source),closed);
  await renew(revoked,source,1,409);await renew(revoked,target,1,409);await fixture("clean",revoked.session_id);
  // 撤销与续租并发，续租可在线性化点之前成功；最终状态必须关闭。
  await fixture("rates");
  const race=await create();await accept(race);
  const results=await Promise.all([call("PUT",`${path(race)}/lease`,source.token,{expected_grant:"media_session",lease_generation:1}),call("DELETE",`${path(race)}/lease`,target.token)]);
  assert.ok([200,409].includes(results[0].status));assert.equal(results[1].status,200);
  terminal(await snapshot(race,source),"closed");await renew(race,source,2,409);
  const closeApi=await create();await accept(closeApi);
  terminal(await post(`${path(closeApi)}/close`,source,{reason:"coordination_complete"}),"closed");await renew(closeApi,target,1,409);
  const rotated=await create();await accept(rotated);
  const newSource=await enroll(owner,source);
  await renew(rotated,source,1,401);await renew(rotated,newSource,1,409);await renew(rotated,target,1,409);
  terminal(await snapshot(rotated,target),"closed");
  await fixture("rates");
  const revokedDevice=await post("/v0/sessions",newSource,{target_device_code:target.code,pairing_password:target.pairing_password,wire_version:"ornova/0.2",requested_grant:"media_session"},201);await accept(revokedDevice);
  await fixture("credential",revokedDevice.session_id);
  await renew(revokedDevice,newSource,1,409);await renew(revokedDevice,target,1,401);
  await request("DELETE",`/v0/devices/${target.id}`,owner.token,undefined,204);
  await renew(revokedDevice,target,1,401);await renew(revokedDevice,newSource,1,409);
  terminal(await snapshot(revokedDevice,newSource),"closed");await fixture("clean",revokedDevice.session_id);
  await fixture("rates");
  for(const [d,a] of [[newSource,owner],[third,owner],[foreign,outsider]])await request("DELETE",`/v0/devices/${d.id}`,a.token,undefined,204);
  for(const a of [owner,outsider])await post("/v0/auth/logout",a,undefined,204);
}
