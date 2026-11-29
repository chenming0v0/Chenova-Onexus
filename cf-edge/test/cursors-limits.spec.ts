// SPDX-License-Identifier: AGPL-3.0-only
import { env } from "cloudflare:workers";
import { beforeEach,expect,it } from "vitest";
import { api,pair,create,clearRates,registration,account,identity } from "./helpers";
import { objectId } from "../src/crypto";
import { maintain } from "../src/maintenance";
beforeEach(clearRates);
it("分页游标绑定主体和端点，邮箱小页不跳消息，缺口返回 410",async()=>{
  const {a,source,target}=await pair();await create(source,target);await create(source,target);
  const first=await api("GET","/v0/mailbox?limit=1",target.token);expect(first.value.items).toHaveLength(1);
  await clearRates();
  const second=await api("GET",`/v0/mailbox?limit=1&cursor=${first.value.next_cursor}`,target.token);expect(second.value.items).toHaveLength(1);expect(second.value.items[0].event_id).not.toBe(first.value.items[0].event_id);
  expect((await api("GET",`/v0/mailbox?cursor=${first.value.next_cursor}`,source.token)).status).toBe(410);
  const devices=await api("GET","/v0/devices?limit=1",a.token);expect(devices.value.next_cursor).toBeDefined();
  expect((await api("GET",`/v0/sessions?cursor=${devices.value.next_cursor}`,target.token)).status).toBe(410);
  await env.DB.prepare("DELETE FROM events WHERE recipient=? AND event_id>CAST(? AS INTEGER)").bind(target.id,first.value.items[0].event_id).run();await clearRates();
  expect((await api("GET",`/v0/mailbox?cursor=${first.value.next_cursor}`,target.token)).value.error.code).toBe("CURSOR_EXPIRED");
  expect((await api("GET","/v0/devices?limit=51",a.token)).status).toBe(400);
});
it("每账号挑战数量与每设备邮箱数量硬上限",async()=>{
  const a=await account();await registration(a.token);await registration(a.token);await registration(a.token);
  const next=await identity();const r=await api("POST","/v0/device_challenges",a.token,{device_id:next.device_id,identity_key:next.identity_key});expect(r.status).toBe(429);expect(r.value.error.code).toBe("QUOTA_EXCEEDED");
  const {source,target}=await pair(),id=(await create(source,target)).value.session_id;
  const now=Math.floor(Date.now()/1000);
  await env.DB.batch(Array.from({length:130},()=>env.DB.prepare("INSERT INTO events(recipient,session_id,session_revision,event_type,created_at,expires_at) VALUES(?,?,1,'session_requested',?,?)").bind(target.id,id,now,now+300)));
  const count=await env.DB.prepare("SELECT COUNT(*) AS n FROM events WHERE recipient=?").bind(target.id).first<{n:number}>();expect(count!.n).toBe(128);
  const lease=await env.DB.prepare("SELECT pruned_through FROM devices WHERE device_id=?").bind(target.id).first<{pruned_through:number}>();expect(lease!.pruned_through).toBeGreaterThan(0);
  await env.DB.prepare("UPDATE devices SET polling_until=0 WHERE device_id=?").bind(target.id).run();
  expect((await api("GET","/v0/mailbox",target.token)).value.error.code).toBe("POLL_WINDOW_CLOSED");
});
it("清理过期资源不影响有效令牌与会话",async()=>{
  const {source,target}=await pair(),id=(await create(source,target)).value.session_id,now=Math.floor(Date.now()/1000);
  await env.DB.prepare("INSERT INTO rate_limits(key,count,resets_at) VALUES(?,1,0)").bind(objectId()).run();
  await maintain(env,now);
  expect((await api("GET",`/v0/sessions/${id}`,source.token)).status).toBe(200);
  await env.DB.prepare("UPDATE sessions SET expires_at=? WHERE session_id=?").bind(now-301,id).run();
  await maintain(env,now);expect((await api("GET",`/v0/sessions/${id}`,source.token)).status).toBe(404);
});
