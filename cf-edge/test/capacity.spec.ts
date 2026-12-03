// SPDX-License-Identifier: AGPL-3.0-only
import { env } from "cloudflare:workers";
import { expect,it } from "vitest";
import { account,device,clearRates,pair,create } from "./helpers";
import { dispatch } from "../src/router";
import { maintain } from "../src/maintenance";
import { objectId } from "../src/crypto";
import type { Context } from "../src/types";

it("D1 持续 60 会话/分钟超过旧 cron 速率，创建回收使存量稳定",async()=>{
  await clearRates();const a=await account(),devices=[];
  for(let i=0;i<7;i++){await clearRates();devices.push(await device(a.token));}
  await clearRates();
  const [target,...sources]=devices,base=Math.floor(Date.now()/1000);
  async function request(d:{token:string},method:string,path:string,input:unknown,now:number) {
    const c:Context={env,now,requestId:objectId(),url:new URL(`https://onexus.test${path}`),
      request:new Request(`https://onexus.test${path}`,{method,headers:{Authorization:`Bearer ${d.token}`,"Content-Type":"application/json","Idempotency-Key":objectId()},body:JSON.stringify(input)})};
    return dispatch(c);
  }
  const counts:number[]=[];
  for(let elapsed=0;elapsed<1800;elapsed+=6){
    const now=base+elapsed;
    if(elapsed%30===0)expect((await request(target,"PUT",`/v0/devices/${target.id}/lease`,{accepting_sessions:true,listen_window_seconds:120},now)).status).toBe(200);
    for(const source of sources){
      const created=await request(source,"POST","/v0/sessions",{target_device_code:target.code,pairing_password:target.pairing_password,wire_version:"ornova/0.2",requested_grant:"diagnostic_echo"},now);
      expect(created.status).toBe(201);
      const {session_id}=await created.json() as {session_id:string};
      expect((await request(source,"POST",`/v0/sessions/${session_id}/close`,{reason:"coordination_complete"},now)).status).toBe(200);
    }
    if(elapsed>0&&elapsed%300===0){
      await maintain(env,now);
      expect(await env.DB.prepare("SELECT COUNT(*) FROM sessions WHERE account_id=? AND terminal_at<=?").bind(a.id,now-300).first<number>("COUNT(*)")).toBe(0);
      expect(await env.DB.prepare("SELECT COUNT(*) FROM idempotency i JOIN devices d ON d.device_id=i.principal WHERE d.account_id=? AND i.expires_at<=?").bind(a.id,now).first<number>("COUNT(*)")).toBe(0);
      counts.push(Number(await env.DB.prepare("SELECT COUNT(*) FROM sessions WHERE account_id=?").bind(a.id).first<number>("COUNT(*)")));
    }
  }
  expect(counts).toEqual([300,300,300,300,300]);
},300000);

it("D1 设备会话总量上限原子拒绝，不产生会话或幂等写入",async()=>{
  await clearRates();const {a,source,target}=await pair();
  const first=(await create(source,target)).value.session_id,now=Math.floor(Date.now()/1000);
  await env.DB.prepare("UPDATE sessions SET state='closed',terminal_at=? WHERE session_id=?").bind(now,first).run();
  // 用实际表构造已保留容量，下一次写入仍走真实 API/事务。
  for(let offset=0;offset<399;offset+=50)await env.DB.batch(Array.from({length:Math.min(50,399-offset)},()=>env.DB.prepare(`INSERT INTO sessions(session_id,account_id,initiator_id,target_id,initiator_key,initiator_fingerprint,target_key,target_fingerprint,state,created_at,updated_at,expires_at,terminal_at)
    SELECT ?,account_id,initiator_id,target_id,initiator_key,initiator_fingerprint,target_key,target_fingerprint,'closed',created_at,updated_at,expires_at,terminal_at FROM sessions WHERE session_id=?`).bind(objectId(),first)));
  const before=await env.DB.prepare("SELECT COUNT(*) FROM idempotency WHERE principal=?").bind(source.id).first<number>("COUNT(*)");
  const response=await create(source,target);expect(response.status).toBe(429);expect(response.value.error.code).toBe("QUOTA_EXCEEDED");
  expect(await env.DB.prepare("SELECT COUNT(*) FROM sessions WHERE account_id=?").bind(a.id).first<number>("COUNT(*)")).toBe(400);
  expect(await env.DB.prepare("SELECT COUNT(*) FROM idempotency WHERE principal=?").bind(source.id).first<number>("COUNT(*)")).toBe(before);
});

it("D1 有效幂等记录达到设备上限时回滚业务，过期后创建可回收",async()=>{
  await clearRates();const {source,target}=await pair(),now=Math.floor(Date.now()/1000);
  for(let offset=0;offset<600;offset+=50)await env.DB.batch(Array.from({length:50},()=>env.DB.prepare("INSERT INTO idempotency VALUES(?,?,?,?,?,?)").bind(source.id,"fixture",objectId(),"hash",objectId(),now+600)));
  const rejected=await create(source,target);expect(rejected.status).toBe(429);expect(rejected.value.error.code).toBe("QUOTA_EXCEEDED");
  expect(await env.DB.prepare("SELECT COUNT(*) FROM sessions WHERE initiator_id=?").bind(source.id).first<number>("COUNT(*)")).toBe(0);
  await env.DB.prepare("UPDATE idempotency SET expires_at=0 WHERE principal=?").bind(source.id).run();
  expect((await create(source,target)).status).toBe(201);
  expect(await env.DB.prepare("SELECT COUNT(*) FROM idempotency WHERE principal=?").bind(source.id).first<number>("COUNT(*)")).toBe(401);
  await maintain(env,now);
  expect(await env.DB.prepare("SELECT COUNT(*) FROM idempotency WHERE principal=?").bind(source.id).first<number>("COUNT(*)")).toBe(1);
});
