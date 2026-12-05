// SPDX-License-Identifier: AGPL-3.0-only
import assert from "node:assert/strict";
// 双后端关闭中继时保持相同HTTP语义；真实TURN由独立标准客户端云端验收。
export async function relayScenario(call) {
  const config=await call("GET","/v0/relay/config");
  assert.equal(config.status,200);assert.equal(config.value.enabled,false);
  assert.equal(config.value.protocol,"turn");assert.equal(config.value.allocation_lifetime_seconds,600);
  const registry=await call("GET","/v0/relay/registry");
  assert.equal(registry.status,200);assert.equal(registry.value.verification,"unverified");
  assert.ok(registry.value.notice.includes("未校验"));
  const path="/v0/sessions/1123456789abcdef0123456789abcdef/relay";
  for(const method of ["PUT","DELETE"]){
    const response=await call(method,path,undefined,method==="PUT"?{expected_grant:"media_session"}:undefined);
    assert.equal(response.status,401);
  }
}
