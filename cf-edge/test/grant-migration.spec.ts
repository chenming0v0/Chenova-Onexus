// SPDX-License-Identifier: AGPL-3.0-only
import { applyD1Migrations } from "cloudflare:test";
import { env } from "cloudflare:workers";
import { expect,it } from "vitest";
import worker from "../src/index";
import { b64,random,objectId,sha } from "../src/crypto";
import { identity,responseSchema } from "./helpers";
import { transportIdentity } from "../scripts/transport-fixture.mjs";
declare global { namespace Cloudflare { interface Env { GRANT_MIGRATION_DB:D1Database } } }
it("真实 D1 从旧 schema 升级保留会话、事件、凭据和幂等记录，并固定权限",async()=>{
  const db=env.GRANT_MIGRATION_DB;
  await applyD1Migrations(db,env.TEST_MIGRATIONS.slice(0,2));
  const now=Math.floor(Date.now()/1000),owner=objectId(),source=await identity(),target=await identity();
  const token=`d1_${b64(random(32))}`,pending=objectId(),accepted=objectId(),context=objectId(),secret=b64(random(32));
  await db.prepare("INSERT INTO accounts(account_id,username,salt,password_hash,created_at) VALUES(?,?,?,?,?)").bind(owner,"grant_upgrade","fixture","fixture",now).run();
  for(const d of [source,target])await db.prepare("INSERT INTO devices(device_id,account_id,public_key,fingerprint,display_name,platform,created_at,lease_expires_at,listening_until,polling_until) VALUES(?,?,?,?,?,'windows',?,?,?,?)")
    .bind(d.device_id,owner,d.identity_key.public_key,await sha(new Uint8Array(await crypto.subtle.exportKey("raw",d.keys.publicKey) as ArrayBuffer)),"升级测试设备",now,now+90,now+120,now+120).run();
  await db.prepare("INSERT INTO credentials(token_hash,account_id,device_id,expires_at,created_at) VALUES(?,?,?,?,?)").bind(await sha(token),owner,source.device_id,now+600,now).run();
  for(const [sid,state] of [[pending,"pending"],[accepted,"accepted"]])await db.prepare(`INSERT INTO sessions(session_id,account_id,initiator_id,target_id,initiator_key,initiator_fingerprint,target_key,target_fingerprint,state,created_at,updated_at,expires_at,context_id,admission_secret,admission_expires_at)
    SELECT ?,a.account_id,a.device_id,b.device_id,a.public_key,a.fingerprint,b.public_key,b.fingerprint,?,?,?,?,?,?,?
    FROM devices a,devices b WHERE a.device_id=? AND b.device_id=?`)
    .bind(sid,state,now,now,now+120,state==="accepted"?context:null,state==="accepted"?secret:null,state==="accepted"?now+60:null,source.device_id,target.device_id).run();
  const candidate={kind:"host",transport:"udp",address:"192.0.2.10",port:40000,expires_at:now+55},transport=transportIdentity(source.device_id);
  await db.prepare("UPDATE sessions SET initiator_generation=1,initiator_candidates=?,initiator_transport_identity=? WHERE session_id=?")
    .bind(JSON.stringify([candidate]),JSON.stringify(transport),accepted).run();
  const idem=objectId();
  await db.prepare("INSERT INTO idempotency(principal,operation,key,body_hash,session_id,expires_at) VALUES(?,?,?,?,?,?)")
    .bind(source.device_id,"POST:/v0/sessions",idem,"retained",pending,now+600).run();
  const events=(await db.prepare("SELECT * FROM events ORDER BY event_id").all()).results;
  await applyD1Migrations(db,env.TEST_MIGRATIONS);
  expect((await db.prepare("SELECT * FROM events ORDER BY event_id").all()).results).toEqual(events.map(e=>({...e,requested_grant:"diagnostic_echo"})));
  expect(await db.prepare("SELECT body_hash FROM idempotency WHERE key=?").bind(idem).first("body_hash")).toBe("retained");
  for(const sid of [pending,accepted]) {
    const route=`/v0/sessions/${sid}`;
    const response=await worker.fetch(new Request(`https://onexus.test${route}`,{headers:{Authorization:`Bearer ${token}`}}),{...env,DB:db});
    const value=await response.json() as any;
    expect(response.status).toBe(200);responseSchema("GET",route,response,value);
    expect(value.requested_grant).toBe("diagnostic_echo");
    if(sid===accepted) {
      expect(value.admission).toEqual({context_id:context,admission_secret:secret,expires_at:now+60});
      expect(value.candidate_sets).toEqual([{device_id:source.device_id,candidate_generation:1,candidates:[candidate],transport_identity:transport}]);
    }
    await expect(db.prepare("UPDATE sessions SET requested_grant='media_session' WHERE session_id=?").bind(sid).run()).rejects.toThrow("STATE_CONFLICT");
  }
  // 新媒体插入与触发器走升级后的真实表，省略字段仍安全默认诊断。
  const insert=(sid:string,grant:string|null)=>db.prepare(`INSERT INTO sessions(session_id,account_id,initiator_id,target_id,initiator_key,initiator_fingerprint,target_key,target_fingerprint,state,created_at,updated_at,expires_at,requested_grant)
    SELECT ?,account_id,initiator_id,target_id,initiator_key,initiator_fingerprint,target_key,target_fingerprint,'pending',?,?,?,? FROM sessions WHERE session_id=?`)
    .bind(sid,now,now,now+60,grant,pending).run();
  const media=objectId();await insert(media,"media_session");
  for(const grant of ["unknown",null])await expect(insert(objectId(),grant)).rejects.toThrow();
  await expect(db.prepare("UPDATE sessions SET requested_grant='diagnostic_echo' WHERE session_id=?").bind(media).run()).rejects.toThrow("STATE_CONFLICT");
  await db.prepare("UPDATE sessions SET state='closed',revision=revision+1 WHERE session_id=?").bind(media).run();
  const notices=(await db.prepare("SELECT requested_grant FROM events WHERE session_id=?").bind(media).all()).results;
  expect(notices).toHaveLength(3);expect(notices.every(e=>e.requested_grant==="media_session")).toBe(true);
  await applyD1Migrations(db,env.TEST_MIGRATIONS);
  expect(await db.prepare("SELECT count(*) AS n FROM sessions").first("n")).toBe(3);
});
