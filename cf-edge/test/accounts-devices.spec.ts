// SPDX-License-Identifier: AGPL-3.0-only
import { env,exports } from "cloudflare:workers";
import { beforeEach,expect,it } from "vitest";
import { api,account,device,registration,identity,listening,clearRates,expireToken } from "./helpers";
import { objectId,sha,decode,signingInput } from "../src/crypto";
import worker from "../src/index";
beforeEach(clearRates);
it("D1 注册登录、统一密码错误、作用域、退出与到期",async()=>{
  const a=await account();expect((await api("GET","/v0/account",a.token)).value.account_id).toBe(a.id);
  for(const username of [a.username,"absent_user"]){const r=await api("POST","/v0/auth/login",undefined,{username,password:"wrong-password-123"});expect(r.status).toBe(401);expect(r.value.error.code).toBe("INVALID_CREDENTIALS");}
  const d=await device(a.token);expect(d.code).toMatch(/^[A-Z0-9]{10}$/);expect(d.pairing_password).toHaveLength(12);expect((await api("GET","/v0/account",d.token)).status).toBe(403);
  expect((await api("PUT",`/v0/devices/${d.id}/lease`,a.token,{accepting_sessions:false})).status).toBe(403);
  expect((await api("POST","/v0/auth/logout",a.token)).status).toBe(204);
  expect((await api("GET","/v0/account",a.token)).status).toBe(401);
  expect((await api("GET","/v0/devices",d.token)).status).toBe(200);
  await expireToken(d.token);expect((await api("GET","/v0/devices",d.token)).status).toBe(401);
});
it("默认关闭注册；邀请码只能被一个并发事务消费",async()=>{
  const send=(mode:string|undefined,input:unknown)=>worker.fetch(new Request("https://onexus.test/v0/auth/register",{method:"POST",headers:{"Content-Type":"application/json","CF-Connecting-IP":"192.0.2.3"},body:JSON.stringify(input)}),{...env,REGISTRATION_MODE:mode});
  expect((await send(undefined,{})).status).toBe(403);
  const invite="invite-test-"+objectId();await env.DB.prepare("INSERT INTO invites(code_hash,expires_at) VALUES(?,?)").bind(await sha(invite),Math.floor(Date.now()/1000)+60).run();
  const responses=await Promise.all([1,2].map(i=>send("invite",{username:`invite_${objectId().slice(0,10)}_${i}`,password:"Invite-password-123",invite_code:invite})));
  expect(responses.map(x=>x.status).sort()).toEqual([201,403]);
});
it("真实 Ed25519 持钥证明、字段绑定、挑战单次消费与恢复撤销旧令牌",async()=>{
  const a=await account(),r=await registration(a.token);
  expect(decode(r.challenge.signing_input)).toEqual(decode(signingInput(r.challenge.server_instance_id,r.challenge.normalized_https_origin,a.id,r.challenge.challenge_id,r.challenge.nonce,r.challenge.expires_at,r.person.device_id,r.person.identity_key.public_key)));
  const bad={...r.input,proof:"A".repeat(86)};expect((await api("POST","/v0/devices",a.token,bad)).status).toBe(403);
  const result=await api("POST","/v0/devices",a.token,r.input);expect(result.status).toBe(201);
  expect((await api("POST","/v0/devices",a.token,r.input)).status).toBe(410);
  const fresh=await registration(a.token,Promise.resolve(r.person));
  const restored=await api("POST","/v0/devices",a.token,fresh.input);expect(restored.status).toBe(200);
  expect((await api("GET","/v0/devices",result.value.device_token)).status).toBe(401);
  const renamed=await api("PATCH",`/v0/devices/${r.person.device_id}`,a.token,{display_name:"家里的电脑"});expect(renamed.value.display_name).toBe("家里的电脑");
  expect((await api("PATCH",`/v0/devices/${r.person.device_id}`,a.token,{display_name:"家里的电脑",pairing_password:"Custom-Pair.42"})).status).toBe(200);
  expect((await api("PATCH",`/v0/devices/${r.person.device_id}`,a.token,{display_name:"家里的电脑",pairing_password:"weak"})).status).toBe(400);
  expect((await api("DELETE",`/v0/devices/${r.person.device_id}`,a.token)).status).toBe(204);
  expect((await api("DELETE",`/v0/devices/${r.person.device_id}`,a.token)).status).toBe(204);
  expect((await api("GET","/v0/devices",restored.value.device_token)).status).toBe(401);
});
it("跨账户设备拒绝、租约及挑战 TTL",async()=>{
  const a=await account(),b=await account(),d=await device(a.token);
  expect((await api("GET",`/v0/devices/${d.id}`,b.token)).status).toBe(404);
  const r=await api("POST","/v0/device_challenges",b.token,{device_id:d.id,identity_key:d.person.identity_key});expect(r.status).toBe(409);
  const lease=await listening(d);expect(lease.lease_expires_at-Math.floor(Date.now()/1000)).toBeLessThanOrEqual(90);
  expect((await api("PUT",`/v0/devices/${d.id}/lease`,d.token,{accepting_sessions:false})).status).toBe(429);
  await env.DB.prepare("UPDATE devices SET last_lease_at=0 WHERE device_id=?").bind(d.id).run();
  const renewed=await api("PUT",`/v0/devices/${d.id}/lease`,d.token,{accepting_sessions:true,listen_window_seconds:120});expect(renewed.value.listening_until).toBe(lease.listening_until);
  await env.DB.prepare("UPDATE devices SET lease_expires_at=0 WHERE device_id=?").bind(d.id).run();
  expect((await api("GET",`/v0/devices/${d.id}`,a.token)).value.online).toBe(false);
  const proof=await registration(a.token,identity());await env.DB.prepare("UPDATE challenges SET expires_at=0 WHERE challenge_id=?").bind(proof.challenge.challenge_id).run();
  expect((await api("POST","/v0/devices",a.token,proof.input)).status).toBe(410);
});
it("入口拒绝重复键、额外私钥、超限正文、HTTP 与非白名单 CORS",async()=>{
  for(const [body,status] of [['{"username":"abc","username":"def","password":"Long-password"}',400],[JSON.stringify({username:"abc",password:"Long-password",private_key:"no"}),400],[" ".repeat(16385),413]] as const){
    const r=await exports.default.fetch("https://onexus.test/v0/auth/register",{method:"POST",headers:{"Content-Type":"application/json"},body});expect(r.status).toBe(status);
  }
  expect((await exports.default.fetch("http://onexus.test/v0/health")).status).toBe(400);
  expect((await exports.default.fetch("https://onexus.test/v0/health",{headers:{Origin:"https://evil.test"}})).status).toBe(403);
  expect((await api("GET","/v0/health")).status).toBe(200);
  const caps=(await api("GET","/v0/capabilities")).value;
  expect(caps.features).toMatchObject({accounts:true,devices:true,signaling_mailbox:true,relay:false,punch:false,e2ee_handshake:false,media:false});
  const openapi=await exports.default.fetch("https://onexus.test/openapi.yaml");
  expect(openapi.status).toBe(200);
  expect(openapi.headers.get("Content-Type")).toBe("application/yaml; charset=utf-8");
  const yaml=await openapi.text();expect(yaml).toContain("openapi: 3.1.0");expect(yaml).toContain("/v0/auth/register:");
});
