// SPDX-License-Identifier: AGPL-3.0-only
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { sharedScenario } from "./shared-scenario.mjs";
import * as validators from "../test/generated/validators.ts";
const origin=new URL(process.env.ONEXUS_BASE_URL||"");
assert.equal(origin.protocol,"https:");assert.equal(origin.pathname,"/");assert.equal(origin.username,"");assert.equal(origin.password,"");
const contract=JSON.parse(readFileSync(new URL("../src/contract.json",import.meta.url),"utf8"));
async function call(method,path,token,body,key){
  const headers={};if(token)headers.Authorization=`Bearer ${token}`;if(body!==undefined)headers["Content-Type"]="application/json";if(key)headers["Idempotency-Key"]=key;
  const response=await fetch(new URL(path,origin),{method,headers,body:body===undefined?undefined:JSON.stringify(body),redirect:"error",signal:AbortSignal.timeout(30000)});
  const value=response.status===204?undefined:await response.json();
  assert.equal(response.headers.get("Cache-Control"),"no-store");
  const template=Object.keys(contract.paths).find(p=>new RegExp(`^${p.replace(/\{[^}]+\}/g,"[^/]+")}$`).test(path));
  const op=contract.paths[template][method.toLowerCase()],ref=(op.responses[response.status]||op.responses.default).$ref;
  const schema=contract.components.responses[ref.split("/").at(-1)].content?.["application/json"].schema;
  if(schema){const validate=validators[schema.$ref.split("/").at(-1)];assert.ok(validate(value),JSON.stringify(validate.errors));}
  if(response.status===401)assert.ok(response.headers.get("WWW-Authenticate")?.includes("Bearer"));
  if(response.status===429)assert.ok(Number(response.headers.get("Retry-After"))>0);
  return {status:response.status,value};
}
await sharedScenario(call,{invites:[process.env.ONEXUS_INVITE_1,process.env.ONEXUS_INVITE_2]});
console.log("共享后端闭环通过：账号、签名设备、权限、会话、候选、撤销。");
