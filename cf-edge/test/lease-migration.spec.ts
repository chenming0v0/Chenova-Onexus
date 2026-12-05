// SPDX-License-Identifier: AGPL-3.0-only
import { applyD1Migrations } from "cloudflare:test";
import { env } from "cloudflare:workers";
import { expect,it } from "vitest";
import worker from "../src/index";
import { b64,random,objectId,sha } from "../src/crypto";
import { identity,responseSchema } from "./helpers";
declare global { namespace Cloudflare { interface Env { LEASE_MIGRATION_DB:D1Database } } }
it("v3升级保留诊断及媒体旧期限、事件和幂等记录，不自动授予续租",async()=>{
  const db=env.LEASE_MIGRATION_DB;
  await applyD1Migrations(db,env.TEST_MIGRATIONS.slice(0,3));
  const now=Math.floor(Date.now()/1000),owner=objectId(),source=await identity(),target=await identity();
  const token=`d1_${b64(random(32))}`,ids=[objectId(),objectId(),objectId()];
  await db.prepare("INSERT INTO accounts(account_id,username,salt,password_hash,created_at) VALUES(?,?,?,?,?)").bind(owner,"lease_upgrade","fixture","fixture",now).run();
  for(const d of [source,target])await db.prepare("INSERT INTO devices(device_id,account_id,public_key,fingerprint,display_name,platform,created_at,polling_until) VALUES(?,?,?,?,?,'windows',?,?)")
    .bind(d.device_id,owner,d.identity_key.public_key,await sha(new Uint8Array(await crypto.subtle.exportKey("raw",d.keys.publicKey) as ArrayBuffer)),"升级租约验收",now,now+120).run();
  await db.prepare("INSERT INTO credentials(token_hash,account_id,device_id,expires_at,created_at) VALUES(?,?,?,?,?)").bind(await sha(token),owner,source.device_id,now+600,now).run();
  for(let i=0;i<3;i++)await db.prepare(`INSERT INTO sessions(session_id,account_id,initiator_id,target_id,initiator_key,initiator_fingerprint,target_key,target_fingerprint,state,created_at,updated_at,expires_at,requested_grant)
    SELECT ?,a.account_id,a.device_id,b.device_id,a.public_key,a.fingerprint,b.public_key,b.fingerprint,?,?,?,?,? FROM devices a,devices b WHERE a.device_id=? AND b.device_id=?`)
    .bind(ids[i],i===2?"pending":"accepted",now,now,now+120,i===0?"diagnostic_echo":"media_session",source.device_id,target.device_id).run();
  await db.prepare("INSERT INTO idempotency VALUES(?,?,?,?,?,?)").bind(source.device_id,"retained",objectId(),"retained",ids[1],now+600).run();
  const before=(await db.prepare("SELECT * FROM sessions ORDER BY session_id").all()).results;
  const events=(await db.prepare("SELECT * FROM events ORDER BY event_id").all()).results;
  await applyD1Migrations(db,env.TEST_MIGRATIONS);
  expect((await db.prepare("SELECT * FROM sessions ORDER BY session_id").all()).results).toEqual(before.map(r=>({...r,
    assisted:0,coordination_expires_at:r.state==="accepted"?r.expires_at:null,media_lease_max_expires_at:null,
    initiator_lease_expires_at:null,target_lease_expires_at:null,initiator_lease_generation:0,target_lease_generation:0})));
  expect((await db.prepare("SELECT * FROM events ORDER BY event_id").all()).results).toEqual(events);
  expect(await db.prepare("SELECT body_hash FROM idempotency").first("body_hash")).toBe("retained");
  const call=async(method:string,path:string,body?:unknown)=>{
    const response=await worker.fetch(new Request(`https://onexus.test${path}`,{method,headers:{Authorization:`Bearer ${token}`,"Content-Type":"application/json"},body:body===undefined?undefined:JSON.stringify(body)}),{...env,DB:db});
    const value=await response.json() as any;responseSchema(method,path,response,value);return {response,value};
  };
  for(const [i,sid] of ids.entries()) {
    const result=await call("GET",`/v0/sessions/${sid}`);
    expect(result.response.status).toBe(200);expect(result.value.expires_at).toBe(now+120);
    expect(result.value.requested_grant).toBe(i===0?"diagnostic_echo":"media_session");expect(result.value.media_lease).toBeUndefined();
    expect((await call("PUT",`/v0/sessions/${sid}/lease`,{expected_grant:"media_session",lease_generation:1})).response.status).toBe(409);
  }
  await applyD1Migrations(db,env.TEST_MIGRATIONS);
  expect((await call("GET",`/v0/sessions/${ids[1]}`)).value.expires_at).toBe(now+120);
  const closed=await call("DELETE",`/v0/sessions/${ids[1]}/lease`);
  expect(closed.response.status).toBe(200);expect(closed.value.state).toBe("closed");
});
