// SPDX-License-Identifier: AGPL-3.0-only
import { env } from "cloudflare:workers";
import { it,expect,beforeEach } from "vitest";
import worker from "../src/index";
import { relayScenario } from "../scripts/relay-scenario.mjs";
import { api,clearRates,pair,create } from "./helpers";
import { objectId } from "../src/crypto";
beforeEach(clearRates);
it("共享中继配置合同及CF明确不代理媒体",async()=>{
  await relayScenario(api);
  const {a,source,target}=await pair();
  const s=(await api("POST","/v0/sessions",source.token,{target_device_code:target.code,pairing_password:target.pairing_password,wire_version:"ornova/0.2",requested_grant:"media_session"},objectId())).value;
  const path=`/v0/sessions/${s.session_id}`;
  expect((await api("PUT",path+"/relay",a.token,{expected_grant:"media_session"})).status).toBe(403);
  expect((await api("PUT",path+"/relay",source.token,{expected_grant:"media_session"})).status).toBe(422);
  await api("POST",path+"/accept",target.token,{expected_revision:1,expected_grant:"media_session"},objectId());
  for(const method of ["PUT","DELETE"]){const result=await api(method,path+"/relay",source.token,method==="PUT"?{expected_grant:"media_session"}:undefined);expect(result.status).toBe(422);expect(result.value.error.code).toBe("RELAY_UNAVAILABLE");}
  const diagnostic=(await create(source,target)).value;
  expect((await api("PUT",`/v0/sessions/${diagnostic.session_id}/relay`,source.token,{expected_grant:"media_session"})).status).toBe(409);
});
it("KV条目始终未校验；损坏配置503且不能启用CF中继",async()=>{
  const items=[{id:"self-hosted",label:"自建节点",https_origin:"https://relay.example.com",turn_urls:["turn:8.8.8.8:3478?transport=udp"]}];
  await env.PUBLIC_CONFIG!.put("relay_registry",JSON.stringify({items}));
  const result=await api("GET","/v0/relay/registry");expect(result.value.items).toEqual(items);expect(result.value.verification).toBe("unverified");
  expect((await api("GET","/v0/capabilities")).value.features.relay).toBe(false);
  await env.PUBLIC_CONFIG!.put("relay_registry",JSON.stringify({items:[{...items[0],trusted:true}]}));
  expect((await api("GET","/v0/relay/registry")).status).toBe(503);
  for(const invalid of [
    [items[0],items[0]],
    [{...items[0],turn_urls:["turn:127.0.0.1:3478?transport=udp"]}],
    [{...items[0],turn_urls:["turn:8.8.8.8:65536?transport=udp"]}],
    [{...items[0],https_origin:"https://relay.example.com:443"}]
  ]) {
    await env.PUBLIC_CONFIG!.put("relay_registry",JSON.stringify({items:invalid}));
    expect((await api("GET","/v0/relay/registry")).status).toBe(503);
  }
  await env.PUBLIC_CONFIG!.delete("relay_registry");
  const missing=await worker.fetch(new Request("https://onexus.test/v0/relay/registry"),{...env,PUBLIC_CONFIG:undefined});
  expect(missing.status).toBe(200);
});
