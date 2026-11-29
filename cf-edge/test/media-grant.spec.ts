// SPDX-License-Identifier: AGPL-3.0-only
import { env } from "cloudflare:workers";
import { expect,it } from "vitest";
import { api,clearRates } from "./helpers";
import { mediaGrantScenario } from "../scripts/media-grant-scenario.mjs";
it("媒体权限在真实 API、D1、游标、审批和撤销中保持绑定",async()=>{
  await mediaGrantScenario(api,async(action:string,id?:string)=>{
    if(action==="rates"){await clearRates();return;}
    expect(id).toMatch(/^[0-9a-f]{32}$/);
    if(action==="admission")await env.DB.prepare("UPDATE sessions SET admission_expires_at=0 WHERE session_id=?").bind(id!).run();
    else if(action==="expiry")await env.DB.prepare("UPDATE sessions SET expires_at=? WHERE session_id=?").bind(Math.floor(Date.now()/1000)-1,id!).run();
    else if(action==="clean") {
      const row=await env.DB.prepare("SELECT * FROM sessions WHERE session_id=?").bind(id!).first();
      expect(row?.requested_grant).toBe("media_session");
      for(const field of ["context_id","admission_secret","admission_expires_at","initiator_transport_identity","target_transport_identity"])expect(row?.[field]).toBeNull();
      for(const field of ["initiator_candidates","target_candidates"])expect(row?.[field]).toBe("[]");
    } else throw new Error("未知媒体数据库夹具操作");
  });
});
