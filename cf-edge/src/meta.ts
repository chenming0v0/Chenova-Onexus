// SPDX-License-Identifier: AGPL-3.0-only
import contract from "./contract.json";
import { batch, instance, sql } from "./db";
import { registrationMode } from "./auth";
import { json } from "./errors";
import { punchEnabled } from "./punch-config";
import { valid, resolve } from "./validation";
import type { Context } from "./types";
export async function health(c:Context) {
  await batch(c.env,[sql(c.env,"SELECT singleton FROM instance LIMIT 1")]);
  return json({status:"ok",service_version:"0.1.0-control2.1",server_time:c.now});
}
export async function capabilities(c:Context) {
  const server=await instance(c.env);
  let endpoints:unknown[]=[];
  // 保留现有无票客户端的普通 STUN 发现列表；验票端点只在 PunchGrant 中返回。
  if(c.env.PUBLIC_CONFIG) {
    try { const config=await c.env.PUBLIC_CONFIG.get<{stun_endpoints?:unknown[]}>("public","json");
      if(Array.isArray(config?.stun_endpoints)&&config.stun_endpoints.length<=4&&config.stun_endpoints.every(e=>valid(resolve("#/components/schemas/UdpEndpoint"),e))) endpoints=config.stun_endpoints;
    } catch { endpoints=[]; }
  }
  const limits=Object.fromEntries(Object.entries(contract.components.schemas.Limits.properties).map(([k,v])=>[k,"const" in v?v.const:k==="poll_after_ms"?2000:v.maximum]));
  return json({api_version:"v0",contract_version:"0.1.0-control2.1",server_instance_id:server.instance_id,
    implementation:"cf_edge",deployment_mode:c.env.DEPLOYMENT_MODE==="self_hosted"?"self_hosted":"public",
    registration_mode:registrationMode(c),server_time:c.now,
    features:{accounts:true,devices:true,signaling_mailbox:true,punch:await punchEnabled(c),relay:false,admin:false,e2ee_handshake:false,media:false},
    wire_versions:["ornova/0.2"],stun_endpoints:endpoints,limits});
}
