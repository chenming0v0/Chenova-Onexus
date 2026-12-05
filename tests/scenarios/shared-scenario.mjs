// SPDX-License-Identifier: AGPL-3.0-only
import assert from "node:assert/strict";
import { Buffer } from "node:buffer";
import { transportIdentity } from "./transport-fixture.mjs";
const randomId=()=>Buffer.from(crypto.getRandomValues(new Uint8Array(16))).toString("hex");
// 同一组 HTTP 正反向断言供 workerd 与独立 Rust/CF staging 使用。
/** @param {Function} call @param {{invites?: (string|undefined)[], purgeSessions?: (ids:string[])=>Promise<void>}} [options] */
export async function sharedScenario(call,{invites=[],purgeSessions}={}) {
  const accounts=[],devices=[];
  const requireStatus=async(promise,status)=>{const result=await promise;assert.equal(result.status,status,`HTTP 状态：${result.value?.error?.code||"响应"}`);return result.value;};
  async function makeAccount(index){
    const username=`shared_${randomId().slice(0,18)}`,password=`Strong-${randomId()}`;
    await requireStatus(call("POST","/v0/auth/register",undefined,{username,password,...(invites[index]?{invite_code:invites[index]}:{})}),201);
    const result=await requireStatus(call("POST","/v0/auth/login",undefined,{username,password}),200);
    accounts.push(result.access_token);return result.access_token;
  }
  async function makeDevice(owner){
    const keys=await crypto.subtle.generateKey("Ed25519",true,["sign","verify"]);
    const raw=new Uint8Array(await crypto.subtle.exportKey("raw",keys.publicKey));
    const device_id=Buffer.from(await crypto.subtle.digest("SHA-256",Buffer.concat([Buffer.from("ornova/device/v0\0"),raw]))).toString("hex");
    const identity_key={algorithm:"Ed25519",public_key:Buffer.from(raw).toString("base64url")};
    const challenge=await requireStatus(call("POST","/v0/device_challenges",owner,{device_id,identity_key}),201);
    const proof=Buffer.from(await crypto.subtle.sign("Ed25519",keys.privateKey,Buffer.from(challenge.signing_input,"base64url"))).toString("base64url");
    const result=await requireStatus(call("POST","/v0/devices",owner,{challenge_id:challenge.challenge_id,device_id,identity_key,proof,display_name:"共享验收设备",platform:"windows"}),201);
    const d={owner,id:device_id,code:result.device.device_code,token:result.device_token};devices.push(d);return d;
  }
  try {
    const caps=await requireStatus(call("GET","/v0/capabilities"),200);assert.equal(caps.features.signaling_mailbox,true);assert.deepEqual(caps.wire_versions,["ornova/0.2"]);
    const owner=await makeAccount(0),foreignOwner=await makeAccount(1),foreign=await makeDevice(foreignOwner),source=await makeDevice(owner),target=await makeDevice(owner);
    await requireStatus(call("GET",`/v0/devices/${source.id}`,foreignOwner),404);
    await requireStatus(call("GET","/v0/account",source.token),403);
    await requireStatus(call("PUT",`/v0/devices/${target.id}/lease`,target.token,{accepting_sessions:true,listen_window_seconds:120}),200);
    await requireStatus(call("PUT",`/v0/devices/${foreign.id}/lease`,foreign.token,{accepting_sessions:true,listen_window_seconds:120}),200);
    const input={target_device_id:target.id,wire_version:"ornova/0.2",requested_grant:"diagnostic_echo"},key=randomId();
    await requireStatus(call("POST","/v0/sessions",source.token,{...input,wire_version:"ornova/0.1"},randomId()),422);
    const pending=await requireStatus(call("POST","/v0/sessions",source.token,input,key),201);assert.equal(pending.state,"accepted");assert.ok(pending.admission);
    const retry=await requireStatus(call("POST","/v0/sessions",source.token,input,key),201);assert.equal(retry.session_id,pending.session_id);
    const path=`/v0/sessions/${pending.session_id}`;
    await requireStatus(call("POST",`${path}/accept`,owner,{expected_revision:1},randomId()),403);
    await requireStatus(call("POST",`${path}/accept`,source.token,{expected_revision:1},randomId()),403);
    const acceptKey=randomId();
    const accepted=await requireStatus(call("POST",`${path}/accept`,target.token,{expected_revision:1},acceptKey),200);assert.equal(accepted.state,"accepted");assert.ok(accepted.admission);
    const expires_at=accepted.expires_at-61;
    const identity=transportIdentity(source.id);
    const candidate={candidate_generation:1,transport_identity:identity,candidates:[{kind:"host",transport:"udp",address:"192.0.2.10",port:40000,expires_at}]};
    const receipt=await requireStatus(call("PUT",`${path}/candidates`,source.token,candidate),200);
    await requireStatus(call("PUT",`${path}/candidates`,source.token,{...candidate,candidate_generation:2}),429);
    assert.deepEqual(await requireStatus(call("PUT",`${path}/candidates`,source.token,candidate),200),receipt);
    assert.equal((await requireStatus(call("PUT",`${path}/candidates`,source.token,{...candidate,candidates:[]}),409)).error.code,"STATE_CONFLICT");
    const changed=transportIdentity(source.id,true);
    await requireStatus(call("PUT",`${path}/candidates`,source.token,{...candidate,transport_identity:changed}),409);
    const noIdentity={...candidate};delete noIdentity.transport_identity;
    await requireStatus(call("PUT",`${path}/candidates`,source.token,noIdentity),400);
    for(const invalid of [{...identity,private_key:"forbidden"},{...identity,profile:"old"},{...identity,root_certificate_der:identity.root_certificate_der+"="},
      {...identity,root_certificate_der:Buffer.alloc(2049).toString("base64url")},{...identity,root_certificate_sha256:"0".repeat(64)},
      {...identity,server_name:transportIdentity(target.id).server_name}]) {
      await requireStatus(call("PUT",`${path}/candidates`,source.token,{...candidate,transport_identity:invalid}),400);
    }
    await requireStatus(call("PUT",`${path}/candidates`,owner,candidate),403);
    const third=await makeDevice(owner);
    await requireStatus(call("PUT",`${path}/candidates`,third.token,{...candidate,transport_identity:transportIdentity(third.id)}),404);
    await new Promise(resolve=>setTimeout(resolve,2100));
    const renewed={...candidate,transport_identity:changed,candidate_generation:2,candidates:[{...candidate.candidates[0],port:40001}]};
    await requireStatus(call("PUT",`${path}/candidates`,source.token,renewed),200);
    await requireStatus(call("PUT",`${path}/candidates`,source.token,renewed),200);
    await requireStatus(call("PUT",`${path}/candidates`,source.token,candidate),409);
    const snapshot=await requireStatus(call("GET",path,target.token),200);assert.equal(snapshot.candidate_sets[0].device_id,source.id);assert.deepEqual(snapshot.candidate_sets[0].transport_identity,changed);assert.equal(snapshot.candidate_sets[0].candidate_generation,2);assert.equal(snapshot.candidate_sets[0].candidates[0].port,40001);
    const invite=await requireStatus(call("POST",`/v0/devices/${foreign.id}/assist_code`,foreign.token,{}),200);
    const other=await requireStatus(call("GET","/v0/account",foreignOwner),200);
    const crossInput={target_account:other.username,verification_code:invite.verification_code,wire_version:input.wire_version,requested_grant:"media_session"};
    const cross=await requireStatus(call("POST","/v0/sessions",source.token,crossInput,randomId()),201);
    await requireStatus(call("GET",`/v0/sessions/${cross.session_id}`,foreign.token),200);
    assert.equal(cross.state,"accepted");assert.ok(cross.admission);
    await requireStatus(call("GET",`/v0/sessions/${cross.session_id}`,owner),403);
    const closeKey=randomId();
    const closed=await requireStatus(call("POST",`${path}/close`,source.token,{reason:"coordination_complete"},closeKey),200);assert.equal(closed.state,"closed");assert.equal(closed.admission,undefined);assert.equal(closed.candidate_sets,undefined);
    await requireStatus(call("PUT",`${path}/candidates`,source.token,candidate),409);
    if(purgeSessions) {
      const rejectKey=randomId();
      const rejected=await requireStatus(call("POST","/v0/sessions",source.token,input,randomId()),201);
      const rejectedPath=`/v0/sessions/${rejected.session_id}`;
      assert.equal(rejected.state,"accepted");
      await requireStatus(call("POST",`${rejectedPath}/reject`,target.token,{expected_revision:1},rejectKey),409);
      await purgeSessions([pending.session_id,rejected.session_id]);
      for(const [route,token,body,idem] of [["/v0/sessions",source.token,input,key],
        [`${path}/accept`,target.token,{expected_revision:1},acceptKey],
        [`${path}/close`,source.token,{reason:"coordination_complete"},closeKey]]) {
        assert.equal((await requireStatus(call("POST",route,token,body,idem),410)).error.code,"SESSION_EXPIRED");
      }
      await requireStatus(call("POST",`${path}/close`,source.token,{reason:"connect_failed"},closeKey),409);
      await requireStatus(call("POST",`${path}/accept`,target.token,{expected_revision:1},randomId()),404);
      await requireStatus(call("GET",path,source.token),404);
      await requireStatus(call("GET",path,third.token),404);
      await requireStatus(call("POST",`${path}/accept`,third.token,{expected_revision:1},acceptKey),404);
    }
    await requireStatus(call("DELETE",`/v0/devices/${target.id}`,owner),204);
    await requireStatus(call("GET","/v0/devices",target.token),401);
    await requireStatus(call("PUT",`${path}/candidates`,target.token,{...candidate,transport_identity:transportIdentity(target.id)}),401);
    for(const d of [source,target,third])await requireStatus(call("DELETE",`/v0/devices/${d.id}`,owner),204);
    await requireStatus(call("POST","/v0/auth/logout",owner),204);
    await requireStatus(call("GET","/v0/account",owner),401);
  } finally {
    // 尽力撤销测试凭据，不在输出中记录令牌或密码。
    for(const d of devices)await call("DELETE",`/v0/devices/${d.id}`,d.owner).catch(()=>{});
    for(const token of accounts)await call("POST","/v0/auth/logout",token).catch(()=>{});
  }
}
