// SPDX-License-Identifier: AGPL-3.0-only
import { env } from "cloudflare:workers";
import { expect,it } from "vitest";
import { api,clearRates } from "./helpers";
import { mediaLeaseScenario } from "../scripts/media-lease-scenario.mjs";
it("共享媒体租约合同：双方授权、重试并发、固定窗口、撤销与过期重建",async()=>{
  await mediaLeaseScenario(api,async(action:string,id?:string)=>{
    if(action==="rates"){await clearRates();return;}
    expect(id).toMatch(/^[0-9a-f]{32}$/);
    const now=Math.floor(Date.now()/1000);
    if(action==="age")await env.DB.prepare(`UPDATE sessions SET coordination_expires_at=?,admission_expires_at=?,
      initiator_lease_expires_at=?,target_lease_expires_at=?,expires_at=? WHERE session_id=?`).bind(now-1,now-1,now+30,now+30,now+30,id!).run();
    else if(action==="cap")await env.DB.prepare(`UPDATE sessions SET media_lease_max_expires_at=?,
      initiator_lease_expires_at=?,target_lease_expires_at=?,expires_at=? WHERE session_id=?`).bind(now+20,now+20,now+20,now+20,id!).run();
    else if(action==="stalled")await env.DB.prepare("UPDATE sessions SET target_lease_expires_at=?,expires_at=? WHERE session_id=?").bind(now-1,now-1,id!).run();
    else if(action==="expiry")await env.DB.prepare("UPDATE sessions SET expires_at=?,media_lease_max_expires_at=? WHERE session_id=?").bind(now-1,now-1,id!).run();
    else if(action==="credential")await env.DB.prepare("UPDATE credentials SET expires_at=0 WHERE device_id=(SELECT target_id FROM sessions WHERE session_id=?)").bind(id!).run();
    else if(action==="clean") {
      const row=await env.DB.prepare("SELECT * FROM sessions WHERE session_id=?").bind(id!).first();
      expect(row?.state).toBe("closed");
      for(const field of ["context_id","admission_secret","admission_expires_at","initiator_transport_identity","target_transport_identity"])expect(row?.[field]).toBeNull();
      for(const field of ["initiator_candidates","target_candidates"])expect(row?.[field]).toBe("[]");
    } else throw new Error("未知租约数据库夹具操作");
  });
});
