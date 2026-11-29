// SPDX-License-Identifier: AGPL-3.0-only
import { isIP } from "node:net";
import { json,fail } from "./errors";
import { valid,resolve,body } from "./validation";
import { session,writable } from "./session-store";
import type { Context } from "./types";

export async function relayConfig(_c:Context) {
  return json({enabled:false,protocol:"turn",transport:"udp",realm:"onexus",urls:[],
    credential_ttl_seconds:60,allocation_lifetime_seconds:600,authorization_check_seconds:2,
    max_peer_udp_payload:1452,dont_fragment:false,
    max_allocations_per_device:2,max_allocations_per_account:20,max_allocations:128,
    bytes_per_second_per_device:4000000,packets_per_second_per_device:8000,
    account_rate_multiplier:4,peer_policy:"public_ipv4_only"});
}
export async function relayRegistry(c:Context) {
  let items:unknown[]=[];
  if(c.env.PUBLIC_CONFIG) {
    try {
      const stored=await c.env.PUBLIC_CONFIG.get<{items:unknown[]}>("relay_registry","json");
      if(stored!==null) {
        if(!Array.isArray(stored.items)||stored.items.length>100||!stored.items.every(item=>valid(resolve("#/components/schemas/RelayRegistryEntry"),item)))fail(503,"STORE_UNAVAILABLE");
        const seen=new Set<string>();
        for(const value of stored.items) {
          const entry=value as {id:string;https_origin:string;turn_urls:string[]};
          if(seen.has(entry.id)||new URL(entry.https_origin).origin!==entry.https_origin||!entry.turn_urls.every(publicTurn))fail(503,"STORE_UNAVAILABLE");
          seen.add(entry.id);
        }
        items=stored.items;
      }
    } catch { fail(503,"STORE_UNAVAILABLE"); }
  }
  return json({verification:"unverified",notice:"未校验：条目不构成可信身份或可用性背书，请独立核对HTTPS证书与运营者。",items});
}
export async function relayCredentials(c:Context,id:string) {
  await body(c.request,"RelayCredentialRequest");
  const current=await session(c,id);writable(c,current);
  if(current.state!=="accepted"||current.requested_grant!=="media_session"||current.media_lease_max_expires_at===null)fail(409,"STATE_CONFLICT");
  return fail(422,"RELAY_UNAVAILABLE");
}
export async function revokeRelayCredentials(c:Context,id:string) {
  const current=await session(c,id);
  if(current.requested_grant!=="media_session")fail(409,"STATE_CONFLICT");
  return fail(422,"RELAY_UNAVAILABLE");
}

function publicTurn(value:string):boolean {
  const match=/^turn:([^:]+):([0-9]+)\?transport=udp$/.exec(value);
  if(!match||isIP(match[1])!==4||Number(match[2])<1||Number(match[2])>65535)return false;
  const [a,b,c]=match[1].split(".").map(Number);
  return !(a===0||a===10||a===127||a>=224||(a===100&&b>=64&&b<=127)||(a===169&&b===254)
    ||(a===172&&b>=16&&b<=31)||(a===192&&(b===168||(b===0&&(c===0||c===2))||(b===88&&c===99)))
    ||(a===198&&(b===18||b===19||(b===51&&c===100)))||(a===203&&b===0&&c===113));
}
