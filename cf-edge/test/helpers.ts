// SPDX-License-Identifier: AGPL-3.0-only
import { env,exports } from "cloudflare:workers";
import { expect } from "vitest";
import type { ValidateFunction } from "ajv";
import * as generatedValidators from "./generated/validators";
import contract from "../src/contract.json";
import { b64,decode,deviceId,objectId,sha } from "../src/crypto";
const validators=generatedValidators as unknown as Record<string,ValidateFunction>;
const operations=contract.paths as Record<string,Record<string,any>>;
export function responseSchema(method:string,path:string,response:Response,value:unknown) {
  const template=Object.keys(operations).find(p=>new RegExp(`^${p.replace(/\{[^}]+\}/g,"[^/]+")}$`).test(path.split("?")[0]));
  if(!template)return;
  const op=operations[template][method.toLowerCase()];if(!op)return;
  const declaration=op.responses[String(response.status)]||op.responses.default;
  expect(declaration,`${method} ${template} ${response.status}`).toBeDefined();
  const name=declaration.$ref.split("/").at(-1);
  const schema=(contract.components.responses as Record<string,any>)[name].content?.["application/json"].schema;
  if(!schema){expect(value).toBeUndefined();return;}
  const validator=validators[schema.$ref.split("/").at(-1)];
  expect(validator(value),JSON.stringify(validator.errors)).toBe(true);
}
export async function api(method:string,path:string,token?:string,data?:unknown,key?:string) {
  const headers:Record<string,string>={"CF-Connecting-IP":"192.0.2.1"};
  if(token)headers.Authorization=`Bearer ${token}`;
  if(data!==undefined)headers["Content-Type"]="application/json";
  if(key)headers["Idempotency-Key"]=key;
  const response=await exports.default.fetch(`https://onexus.test${path}`,{method,headers,body:data===undefined?undefined:JSON.stringify(data)});
  const value=response.status===204?undefined:await response.json() as any;

  expect(response.headers.get("Cache-Control")).toBe("no-store");
  if(response.status===401)expect(response.headers.get("WWW-Authenticate")).toContain("Bearer");
  if(response.status===429)expect(Number(response.headers.get("Retry-After"))).toBeGreaterThan(0);
  responseSchema(method,path,response,value);
  return {status:response.status,value,response};
}
export const clearRates=()=>env.DB.prepare("DELETE FROM rate_limits").run();
export async function account() {
  const username=`u_${objectId().slice(0,16)}`,password="Test-password-strong-123";
  expect((await api("POST","/v0/auth/register",undefined,{username,password})).status).toBe(201);
  const login=await api("POST","/v0/auth/login",undefined,{username,password});expect(login.status).toBe(200);
  return {token:login.value.access_token as string,id:login.value.account.account_id as string,username,password};
}
export async function identity() {
  const keys=await crypto.subtle.generateKey("Ed25519",true,["sign","verify"]) as CryptoKeyPair;
  const exported=await crypto.subtle.exportKey("raw",keys.publicKey);
  if(!(exported instanceof ArrayBuffer))throw new TypeError("Ed25519 原始公钥导出必须返回 ArrayBuffer。");
  const raw=new Uint8Array(exported);
  return {keys,device_id:await deviceId(raw),identity_key:{algorithm:"Ed25519",public_key:b64(raw)}};
}
export async function registration(token:string,who=identity()) {
  const person=await who;
  const challenge=await api("POST","/v0/device_challenges",token,{device_id:person.device_id,identity_key:person.identity_key});expect(challenge.status).toBe(201);
  const proof=b64(new Uint8Array(await crypto.subtle.sign("Ed25519",person.keys.privateKey,decode(challenge.value.signing_input))));
  return {person,challenge:challenge.value,input:{challenge_id:challenge.value.challenge_id,device_id:person.device_id,identity_key:person.identity_key,proof,display_name:"测试设备",platform:"windows"}};
}
export async function device(token:string) {
  const r=await registration(token);const result=await api("POST","/v0/devices",token,r.input);expect(result.status).toBe(201);
  return {token:result.value.device_token as string,id:r.person.device_id,code:result.value.device.verification_code as string,username:(await api("GET","/v0/account",token)).value.username as string,person:r.person};
}
export async function listening(d:{id:string;token:string}) {
  const result=await api("PUT",`/v0/devices/${d.id}/lease`,d.token,{accepting_sessions:true,listen_window_seconds:120});expect(result.status).toBe(200);return result.value;
}
export async function pair() {const a=await account(),source=await device(a.token),target=await device(a.token);await listening(target);return {a,source,target};}
export const create=(source:{token:string},target:{code:string;username:string},key=objectId())=>api("POST","/v0/sessions",source.token,{target_device_code:target.code,target_username:target.username,wire_version:"ornova/0.2",requested_grant:"diagnostic_echo"},key);
export async function expireToken(token:string) {await env.DB.prepare("UPDATE credentials SET expires_at=0 WHERE token_hash=?").bind(await sha(token)).run();}
