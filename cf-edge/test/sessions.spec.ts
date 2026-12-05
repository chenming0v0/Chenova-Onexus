// SPDX-License-Identifier: AGPL-3.0-only
import { env } from "cloudflare:workers";
import { beforeEach,expect,it } from "vitest";
import { api,account,device,pair,create,clearRates } from "./helpers";
import { transportIdentity } from "../scripts/transport-fixture.mjs";
import { objectId } from "../src/crypto";
beforeEach(clearRates);
it("同账号设备身份可直接授权，候选与会话仍按设备令牌隔离",async()=>{
  const {a,source,target}=await pair(),directKey=objectId();
  const direct=await api("POST","/v0/sessions",source.token,{target_device_id:target.id,wire_version:"ornova/0.2",requested_grant:"diagnostic_echo"},directKey);
  expect((await api("POST","/v0/sessions",source.token,{target_device_id:target.id,wire_version:"ornova/0.2",requested_grant:"diagnostic_echo"},directKey)).value.session_id).toBe(direct.value.session_id);
  expect(direct.status).toBe(201);expect(direct.value.state).toBe("accepted");expect(direct.value.admission).toBeDefined();
  const id=direct.value.session_id,path=`/v0/sessions/${id}`;
  expect((await api("POST","/v0/sessions",source.token,{target_device_id:target.id,wire_version:"ornova/9",requested_grant:"diagnostic_echo"},objectId())).status).toBe(422);
  expect((await api("GET","/v0/mailbox",target.token)).value.items[0].event_type).toBe("session_accepted");
  expect((await api("POST",`${path}/accept`,a.token,{expected_revision:1},objectId())).status).toBe(403);
  expect((await api("POST",`${path}/accept`,source.token,{expected_revision:1},objectId())).status).toBe(403);
  expect((await api("POST",`${path}/accept`,target.token,{expected_revision:1},objectId())).value.state).toBe("accepted");
  expect((await api("POST",`${path}/reject`,target.token,{expected_revision:1},objectId())).status).toBe(409);
  const candidate={candidate_generation:1,transport_identity:transportIdentity(source.id),candidates:[{kind:"host",transport:"udp",address:"192.168.1.10",port:5000,expires_at:Math.floor(Date.now()/1000)+60}]};
  const published=await api("PUT",`${path}/candidates`,source.token,candidate);expect(published.status).toBe(200);
  expect((await api("GET",path,target.token)).value.candidate_sets[0].device_id).toBe(source.id);
  expect((await api("GET","/v0/sessions",source.token)).value.items.some((x:any)=>x.session_id===id)).toBe(true);
  const closed=await api("POST",`${path}/close`,source.token,{reason:"coordination_complete"},objectId());expect(closed.value.state).toBe("closed");expect(closed.value).not.toHaveProperty("admission");
});
it("跨账号使用对方的账号和设备验证码直接协助",async()=>{
  const {source,target}=await pair(),other=await account(),foreign=await device(other.token);
  const wrong=await api("POST","/v0/sessions",foreign.token,{target_device_code:target.code,target_username:other.username,wire_version:"ornova/0.2",requested_grant:"diagnostic_echo"},objectId());
  expect(wrong.status).toBe(401);expect(wrong.value.error.code).toBe("INVALID_CREDENTIALS");
  const body={wire_version:"ornova/0.2",requested_grant:"media_session"};
  for(const fields of [{target_device_code:target.code},{target_username:target.username},{target_device_id:target.id,target_device_code:target.code,target_username:target.username}])
    expect((await api("POST","/v0/sessions",foreign.token,{...body,...fields},objectId())).status).toBe(400);
  expect((await api("POST","/v0/sessions",foreign.token,{...body,target_username:target.username,target_device_code:"0000000000"},objectId())).status).toBe(401);
  expect((await api("POST","/v0/sessions",foreign.token,{...body,target_device_id:target.id},objectId())).status).toBe(404);
  const created=await create(foreign,target);expect(created.value.authorization_method).toBe("account_device_code");expect(created.status).toBe(201);expect(created.value.state).toBe("accepted");
  const id=created.value.session_id;
  expect((await api("GET",`/v0/sessions/${id}`,target.token)).status).toBe(200);
  expect((await api("POST",`/v0/sessions/${id}/accept`,target.token,{expected_revision:1},objectId())).status).toBe(200);
  expect((await api("GET",`/v0/sessions/${id}`,source.token)).status).toBe(404);
  expect((await api("GET","/v0/sessions",other.token)).status).toBe(403);
});
it("并发创建重试只生成一条自动授权会话",async()=>{
  const {source,target}=await pair(),key=objectId();
  const requests=await Promise.all([create(source,target,key),create(source,target,key)]);
  expect(requests.map(x=>x.status)).toEqual([201,201]);expect(requests[0].value.session_id).toBe(requests[1].value.session_id);
  const id=requests[0].value.session_id;
  expect(requests[0].value.state).toBe("accepted");expect(requests[0].value.revision).toBe(1);
  const rows=await env.DB.prepare("SELECT event_type,recipient FROM events WHERE session_id=?").bind(id).all();
  expect(rows.results).toHaveLength(2);expect(rows.results.map((x:any)=>x.event_type)).toEqual(["session_accepted","session_accepted"]);
});
it("已授权会话过期或撤销时立即失效",async()=>{
  const {a,source,target}=await pair();
  const id=(await create(source,target)).value.session_id,path=`/v0/sessions/${id}`;
  await env.DB.prepare("UPDATE sessions SET expires_at=? WHERE session_id=?").bind(Math.floor(Date.now()/1000)-1,id).run();
  const expired=await api("GET",path,source.token);expect(expired.value.state).toBe("expired");expect(expired.value).not.toHaveProperty("candidate_sets");
  expect((await api("POST",`${path}/accept`,target.token,{expected_revision:1},objectId())).status).toBe(410);
  expect((await api("PUT",`${path}/candidates`,source.token,{candidate_generation:1,transport_identity:transportIdentity(source.id),candidates:[]})).status).toBe(410);
  const next=(await create(source,target)).value.session_id;
  expect((await api("DELETE",`/v0/devices/${target.id}`,a.token)).status).toBe(204);
  expect((await api("GET",`/v0/sessions/${next}`,target.token)).status).toBe(401);
  expect((await api("GET",`/v0/sessions/${next}`,source.token)).value.close_reason).toBe("device_revoked");
});
it("自动授权后仍拒绝非 IP 候选和越界 TTL",async()=>{
  const {source,target}=await pair(),id=(await create(source,target)).value.session_id,path=`/v0/sessions/${id}`;
  for(const address of ["https://example.com","example.com","fe80::1%eth0"])expect((await api("PUT",`${path}/candidates`,source.token,{candidate_generation:1,transport_identity:transportIdentity(source.id),candidates:[{kind:"host",transport:"udp",address,port:5000,expires_at:Math.floor(Date.now()/1000)+60}]})).status).toBe(400);
  expect((await api("PUT",`${path}/candidates`,source.token,{candidate_generation:1,transport_identity:transportIdentity(source.id),candidates:[{kind:"host",transport:"udp",address:"127.0.0.1",port:5000,expires_at:Math.floor(Date.now()/1000)+600}]})).status).toBe(400);
});
