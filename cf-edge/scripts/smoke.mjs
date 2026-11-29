// SPDX-License-Identifier: AGPL-3.0-only
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { execFileSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { relayScenario } from "./relay-scenario.mjs";
import { sharedScenario } from "./shared-scenario.mjs";
import { mediaLeaseScenario } from "./media-lease-scenario.mjs";
import { mediaGrantScenario } from "./media-grant-scenario.mjs";
import * as validators from "../test/generated/validators.ts";
const origin=new URL(process.env.ONEXUS_BASE_URL||"");
assert.equal(origin.protocol,"https:");assert.equal(origin.pathname,"/");assert.equal(origin.username,"");assert.equal(origin.password,"");
const contract=JSON.parse(readFileSync(new URL("../src/contract.json",import.meta.url),"utf8"));
async function call(method,path,token,body,key){
  const headers={};if(token)headers.Authorization=`Bearer ${token}`;if(body!==undefined)headers["Content-Type"]="application/json";if(key)headers["Idempotency-Key"]=key;
  const response=await fetch(new URL(path,origin),{method,headers,body:body===undefined?undefined:JSON.stringify(body),redirect:"error",signal:AbortSignal.timeout(30000)});
  const value=response.status===204?undefined:await response.json();
  assert.equal(response.headers.get("Cache-Control"),"no-store");
  const template=Object.keys(contract.paths).find(p=>new RegExp(`^${p.replace(/\{[^}]+\}/g,"[^/]+")}$`).test(path.split("?")[0]));
  const op=contract.paths[template][method.toLowerCase()],ref=(op.responses[response.status]||op.responses.default).$ref;
  const schema=contract.components.responses[ref.split("/").at(-1)].content?.["application/json"].schema;
  if(schema){const validate=validators[schema.$ref.split("/").at(-1)];assert.ok(validate(value),JSON.stringify(validate.errors));}
  if(response.status===401)assert.ok(response.headers.get("WWW-Authenticate")?.includes("Bearer"));
  if(response.status===429)assert.ok(Number(response.headers.get("Retry-After"))>0);
  return {status:response.status,value};
}
const purgeSessions=process.env.ONEXUS_TEST_DB?async(ids)=>{
  assert.equal(process.env.CI,"true");
  execFileSync(process.env.ONEXUS_TEST_PYTHON,[fileURLToPath(new URL("../../tests/shared_contract.py",import.meta.url)),"--purge",JSON.stringify(ids)],{stdio:"pipe"});
}:undefined;
if(process.env.ONEXUS_TEST_SCENARIO==="relay") {
  await relayScenario(call);
  console.log("共享中继HTTP合同通过。");
} else if(process.env.ONEXUS_TEST_SCENARIO==="media_lease") {
  assert.ok(process.env.ONEXUS_TEST_DB);assert.equal(process.env.GITHUB_ACTIONS,"true");
  await mediaLeaseScenario(call,async(action,id)=>{
    execFileSync(process.env.ONEXUS_TEST_PYTHON,[fileURLToPath(new URL("../../tests/media_lease_fixture.py",import.meta.url)),action,...(id?[id]:[])],{stdio:"pipe"});
  });
  console.log("共享媒体续租合同通过：双方租约、并发、短协调窗口、撤销、过期重建。");
} else if(process.env.ONEXUS_TEST_SCENARIO==="media_grant") {
  assert.ok(process.env.ONEXUS_TEST_DB);assert.equal(process.env.GITHUB_ACTIONS,"true");
  await mediaGrantScenario(call,async(action,id)=>{
    execFileSync(process.env.ONEXUS_TEST_PYTHON,[fileURLToPath(new URL("../../tests/media_grant_fixture.py",import.meta.url)),action,...(id?[id]:[])],{stdio:"pipe"});
  });
  console.log("共享媒体授权场景通过：签名、固定权限、审批、游标、期限与设备撤销。");
} else {
  await sharedScenario(call,{invites:[process.env.ONEXUS_INVITE_1,process.env.ONEXUS_INVITE_2],purgeSessions});
  console.log("共享后端闭环通过：账号、签名设备、权限、会话、候选、撤销。");
}
