// SPDX-License-Identifier: AGPL-3.0-only
import { env } from "cloudflare:workers";
import { maintain } from "../src/maintenance";
import { it,expect } from "vitest";
import { sharedScenario } from "../scripts/shared-scenario.mjs";
import { api } from "./helpers";
it("执行 CF 与 Rust 共用的 HTTP 验收场景",async()=>{
  await sharedScenario(api,{purgeSessions:async(ids:string[])=>{
    const now=Math.floor(Date.now()/1000);
    for(const id of ids)await env.DB.prepare("UPDATE sessions SET terminal_at=?,expires_at=? WHERE session_id=?").bind(now-301,now-301,id).run();
    await maintain(env,now);
    for(const id of ids){
      expect(await env.DB.prepare("SELECT COUNT(*) AS n FROM sessions WHERE session_id=?").bind(id).first("n")).toBe(0);
      expect(Number(await env.DB.prepare("SELECT COUNT(*) AS n FROM idempotency WHERE session_id=? AND expires_at>?").bind(id,now).first("n"))).toBeGreaterThan(0);
    }
  }});
});
