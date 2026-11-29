// SPDX-License-Identifier: AGPL-3.0-only
import assert from "node:assert/strict";
import { Buffer } from "node:buffer";
const randomId=()=>Buffer.from(crypto.getRandomValues(new Uint8Array(16))).toString("hex");
// 同一组 HTTP 正反向断言供 workerd 与独立 Rust/CF staging 使用。
export async function sharedScenario(call,{invites=[]}={}) {
  const accounts=[],devices=[];
  const requireStatus=async(promise,status)=>{const result=await promise;assert.equal(result.status,status,`HTTP 状态：${result.value?.error?.code||"响应"}`);return result.value;};
  async function makeAccount(index){
    const username=`shared_${randomId().slice(0,18)}`,password=`strong-${randomId()}`;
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
    const d={owner,id:device_id,token:result.device_token};devices.push(d);return d;
  }
  try {
    const caps=await requireStatus(call("GET","/v0/capabilities"),200);assert.equal(caps.features.signaling_mailbox,true);
    const owner=await makeAccount(0),foreign=await makeAccount(1),source=await makeDevice(owner),target=await makeDevice(owner);
    await requireStatus(call("GET",`/v0/devices/${source.id}`,foreign),404);
    await requireStatus(call("GET","/v0/account",source.token),403);
    await requireStatus(call("PUT",`/v0/devices/${target.id}/lease`,target.token,{accepting_sessions:true,listen_window_seconds:120}),200);
    const input={target_device_id:target.id,wire_version:"ornova/0.1",requested_grant:"diagnostic_echo"},key=randomId();
    const pending=await requireStatus(call("POST","/v0/sessions",source.token,input,key),201);assert.equal(pending.state,"pending");assert.equal(pending.admission,undefined);
    const retry=await requireStatus(call("POST","/v0/sessions",source.token,input,key),201);assert.equal(retry.session_id,pending.session_id);
    const path=`/v0/sessions/${pending.session_id}`;
    await requireStatus(call("POST",`${path}/accept`,owner,{expected_revision:1},randomId()),403);
    await requireStatus(call("POST",`${path}/accept`,source.token,{expected_revision:1},randomId()),403);
    const accepted=await requireStatus(call("POST",`${path}/accept`,target.token,{expected_revision:1},randomId()),200);assert.equal(accepted.state,"accepted");assert.ok(accepted.admission);
    const expires_at=accepted.expires_at-61;
    await requireStatus(call("PUT",`${path}/candidates`,source.token,{candidate_generation:1,candidates:[{kind:"host",transport:"udp",address:"192.0.2.10",port:40000,expires_at}]}),200);
    const snapshot=await requireStatus(call("GET",path,target.token),200);assert.equal(snapshot.candidate_sets[0].device_id,source.id);
    const closed=await requireStatus(call("POST",`${path}/close`,source.token,{reason:"coordination_complete"},randomId()),200);assert.equal(closed.state,"closed");assert.equal(closed.admission,undefined);assert.equal(closed.candidate_sets,undefined);
    await requireStatus(call("DELETE",`/v0/devices/${target.id}`,owner),204);
    await requireStatus(call("GET","/v0/devices",target.token),401);
    for(const d of [source,target])await requireStatus(call("DELETE",`/v0/devices/${d.id}`,owner),204);
    await requireStatus(call("POST","/v0/auth/logout",owner),204);
    await requireStatus(call("GET","/v0/account",owner),401);
  } finally {
    // 尽力撤销测试凭据，不在输出中记录令牌或密码。
    for(const d of devices)await call("DELETE",`/v0/devices/${d.id}`,d.owner).catch(()=>{});
    for(const token of accounts)await call("POST","/v0/auth/logout",token).catch(()=>{});
  }
}
