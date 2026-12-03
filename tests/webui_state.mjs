// SPDX-License-Identifier: AGPL-3.0-only
// GitHub云端执行真实页面脚本，复现跨profile晚到响应和退出时凭据清除。
import assert from "node:assert/strict";
import fs from "node:fs";
import vm from "node:vm";
import { operations } from "../webui/operations.js";
assert.equal(process.env.GITHUB_ACTIONS,"true");
assert.equal(process.env.RUNNER_ENVIRONMENT,"github-hosted");
class Element {
  constructor(){this.value="";this.textContent="";this.children=[];this.disabled=false;this.hidden=false;this.listeners={};this.classList={toggle(){},add(){},remove(){}};}
  append(...values){this.children.push(...values);}
  replaceChildren(...values){this.children=values;}
  addEventListener(name,fn){this.listeners[name]=fn;}
}
const elements=new Map(),get=id=>{if(!elements.has(id))elements.set(id,new Element());return elements.get(id);};
const pending=[];
const context=vm.createContext({URL,AbortSignal,operations,console,location:{protocol:"https:",origin:"https://one.example"},document:{getElementById:get,createElement:()=>new Element()},window:{addEventListener(){}},fetch:(url,options)=>new Promise(resolve=>pending.push({url:String(url),options,resolve})),confirm:()=>true,prompt:()=>null});
vm.runInContext(fs.readFileSync(new URL("../webui/app.js",import.meta.url),"utf8").replace(/^import .*operations.*;$/m,"")+"\nglobalThis.test={connect,api,state,reset};",context);
const flush=()=>new Promise(resolve=>setImmediate(resolve));
function reply(origin,path,value){const i=pending.findIndex(r=>r.url===origin+path);assert.ok(i>=0,`${origin}${path}`);pending.splice(i,1)[0].resolve({status:200,ok:true,json:async()=>value});}
const caps={implementation:"rust_server",registration_mode:"invite",contract_version:"v0",features:{accounts:true,signaling_mailbox:true,relay:true}};
async function connected(origin){const done=context.test.connect(origin);reply(origin,"/v0/capabilities",caps);await flush();reply(origin,"/v0/relay/config",{enabled:false});reply(origin,"/v0/relay/registry",{items:[]});await done;}
await connected("https://one.example");
context.test.state.accountToken="account-one";context.test.state.deviceToken="device-one";get("relay-credential").textContent="secret-one";
const late=context.test.api("get_account",{token:context.test.state.accountToken}).catch(e=>e);
const oldConnect=context.test.connect("https://slow.example");
await connected("https://two.example");
reply("https://one.example","/v0/account",{username:"old"});
reply("https://slow.example","/v0/capabilities",caps);
assert.equal((await late).name,"StaleProfile");await oldConnect;
assert.equal(context.test.state.origin,"https://two.example");
assert.equal(context.test.state.accountToken,"");assert.equal(context.test.state.deviceToken,"");assert.equal(get("relay-credential").textContent,"");
assert.equal(get("connection").textContent,"控制面已连接");assert.equal(get("refresh-devices").disabled,true);
assert.ok(pending.every(r=>!r.options.headers.Authorization),"旧profile令牌被发往新服务器");
context.test.state.accountToken="account-two";context.test.state.deviceToken="device-two";get("relay-credential").textContent="secret-two";
const logout=get("logout").onclick();
assert.equal(context.test.state.accountToken,"");assert.equal(context.test.state.deviceToken,"");assert.equal(get("relay-credential").textContent,"");
reply("https://two.example","/v0/auth/logout",{});await logout;
// 直接操作页面注册按钮，校验错误保留草稿，合规输入才发送请求。
for(const [username,password] of [["辰林","Abcdefghi!"],["alice","Abcdefgh!"],["alice","abcdefghi!"],["alice","ABCDEFGHI!"],["alice","Abcdefghij"]]){
  get("username").value=username;get("password").value=password;
  const before=pending.length;
  await get("register").onclick();
  assert.equal(pending.length,before);assert.equal(get("password").value,password);
  assert.ok(get("notice").textContent.includes("须"));
}
for(const password of ["Abcdefghi!","Abcdefghi."]){
  get("username").value="alice";get("password").value=password;
  const registration=get("register").onclick();
  assert.equal(JSON.parse(pending.at(-1).options.body).password,password);
  reply("https://two.example","/v0/auth/register",{});await registration;
  assert.equal(get("password").value,"");
}
get("username").value="alice";get("password").value="legacy-password-12";
const login=get("login-form").listeners.submit();
assert.equal(JSON.parse(pending.at(-1).options.body).password,"legacy-password-12");
reply("https://two.example","/v0/auth/login",{access_token:"old-account",account:{username:"alice"}});
await flush();reply("https://two.example","/v0/devices",{items:[]});await login;
assert.equal(get("password").value,"");assert.equal(get("account-state").textContent,"alice");
fs.mkdirSync("dist",{recursive:true});fs.writeFileSync("dist/webui-verification.json",JSON.stringify({result:"passed",profile_isolation:true,late_response_rejected:true,logout_immediate_cleanup:true,engine:"node-vm DOM harness; browser rendering pending"})+"\n");
