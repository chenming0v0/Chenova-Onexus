// SPDX-License-Identifier: AGPL-3.0-only
import { operations } from "./operations.js";
const $=id=>document.getElementById(id);
const state={origin:"",accountToken:"",deviceToken:"",epoch:0,devicesCursor:null,sessionsCursor:null};
const labels={accounts:"账号",devices:"设备",signaling_mailbox:"信令协调",punch:"打洞服务",relay:"中继",admin:"管理员",e2ee_handshake:"端到端握手",media:"媒体"};
const statusNames={pending:"等待批准",accepted:"已批准协调",rejected:"已拒绝",closed:"已关闭",expired:"已过期"};
function notice(message,error=false){$("notice").textContent=message;$("notice").classList.toggle("error",error);}
function node(tag,text,className){const n=document.createElement(tag);if(text!==undefined)n.textContent=text;if(className)n.className=className;return n;}
function reset(){state.epoch++;state.accountToken="";state.deviceToken="";state.devicesCursor=null;state.sessionsCursor=null;$("password").value="";$("device-token").value="";$("account-state").textContent="未登录";$("login-form").hidden=false;$("logout").hidden=true;$("refresh-devices").disabled=true;$("refresh-sessions").disabled=true;$("more-devices").hidden=true;$("more-sessions").hidden=true;$("devices").replaceChildren(node("p","登录后可查看设备身份与在线状态。","empty"));$("sessions").replaceChildren(node("p","尚未选择设备身份。","empty"));}
async function api(operation,{token,body,id,cursor}={}){
  const spec=operations[operation];let path=spec.path;if(id)path=path.replace("{device_id}",encodeURIComponent(id));
  const url=new URL(path,state.origin);if(cursor)url.searchParams.set("cursor",cursor);
  const headers={};if(token)headers.Authorization=`Bearer ${token}`;if(body!==undefined)headers["Content-Type"]="application/json";
  const epoch=state.epoch;
  const response=await fetch(url,{method:spec.method,headers,body:body===undefined?undefined:JSON.stringify(body),credentials:"omit",cache:"no-store",redirect:"error",referrerPolicy:"no-referrer",signal:AbortSignal.timeout(15000)});
  if(epoch!==state.epoch)throw new Error("服务或身份已切换，请重试。");
  const result=response.status===204?undefined:await response.json();
  if(epoch!==state.epoch)throw new Error("服务或身份已切换，请重试。");
  if(!response.ok)throw new Error(`${result?.error?.message||"服务请求失败"}（${result?.error?.code||response.status}）`);
  return result;
}
function run(button,action){return async event=>{event?.preventDefault();if(button.disabled)return;button.disabled=true;try{await action();}catch(error){notice(error.message,true);}finally{button.disabled=false;}};}
async function devices(more=false){const data=await api("list_devices",{token:state.accountToken,cursor:more?state.devicesCursor:undefined});if(!more)$("devices").replaceChildren();
  for(const device of data.items){const card=node("article",undefined,"item"),top=node("div",undefined,"section-title");top.append(node("h3",device.display_name),node("span",device.online?"在线":"离线",`badge ${device.online?"ok":""}`));card.append(top,node("p",`${device.platform==="windows"?"Windows":"Android"} · ${device.accepting_sessions?"正在等待连接":"未开启等待"}`),node("code",device.device_id),node("p",`公钥指纹：${device.identity_key.fingerprint_sha256}`));
    const actions=node("div",undefined,"actions"),rename=node("button","改名","secondary"),revoke=node("button","撤销","secondary danger");
    rename.onclick=run(rename,async()=>{const name=prompt("设备显示名",device.display_name);if(name===null)return;await api("update_device",{token:state.accountToken,id:device.device_id,body:{display_name:name}});await devices();notice("设备名已更新。");});
    revoke.onclick=run(revoke,async()=>{if(!confirm(`撤销“${device.display_name}”的访问凭据并关闭未完成会话？`))return;await api("revoke_device",{token:state.accountToken,id:device.device_id});await devices();notice("设备已撤销。");});
    actions.append(rename,revoke);card.append(actions);$("devices").append(card);
  }
  if(!$("devices").children.length)$("devices").append(node("p","还没有登记设备。请从客户端完成设备持钥登记。","empty"));state.devicesCursor=data.next_cursor;$("more-devices").hidden=!data.next_cursor;
}
async function sessions(more=false){const data=await api("list_sessions",{token:state.deviceToken,cursor:more?state.sessionsCursor:undefined});if(!more)$("sessions").replaceChildren();
  for(const session of data.items){const card=node("article",undefined,"item");card.append(node("strong",statusNames[session.state]||session.state),node("p",`会话 ${session.session_id}`),node("p",`修订 ${session.revision} · ${new Date(session.expires_at*1000).toLocaleString("zh-CN")} 到期`));$("sessions").append(card);}
  if(!$("sessions").children.length)$("sessions").append(node("p","当前设备没有保留中的会话。","empty"));state.sessionsCursor=data.next_cursor;$("more-sessions").hidden=!data.next_cursor;
}
$("api-url").value=location.protocol==="https:"?location.origin:"";
$("server-form").addEventListener("submit",run($("server-form").querySelector("button"),async()=>{
  const url=new URL($("api-url").value);if(url.protocol!=="https:"||url.username||url.password||url.search||url.hash||url.pathname!=="/")throw new Error("请输入不含路径或凭据的 HTTPS 服务地址。");
  reset();state.origin=url.origin;$("login").disabled=true;$("use-device").disabled=true;$("features").replaceChildren();$("connection").textContent="连接中";$("connection").classList.remove("ok");
  try {const data=await api("get_capabilities");$("connection").textContent="控制面已连接";$("connection").classList.add("ok");$("server-detail").textContent=`${data.implementation==="cf_edge"?"Cloudflare 控制面":"自建控制面"} · 注册${{open:"开放",invite:"需要邀请码",closed:"已关闭"}[data.registration_mode]} · ${data.contract_version}`;
    for(const [name,value] of Object.entries(data.features))$("features").append(node("span",`${labels[name]||name} · ${value?"可用":"未启用"}`,value?"available":""));
    $("login").disabled=!data.features.accounts;$("use-device").disabled=!data.features.signaling_mailbox;notice("服务能力已更新，可以登录账号。");
  }catch(error){$("connection").textContent="连接失败";throw error;}
}));
$("login-form").addEventListener("submit",run($("login"),async()=>{try{const data=await api("login",{body:{username:$("username").value,password:$("password").value}});state.accountToken=data.access_token;$("account-state").textContent=data.account.username;$("login-form").hidden=true;$("logout").hidden=false;$("refresh-devices").disabled=false;await devices();notice("已登录，设备列表已更新。");}finally{$("password").value="";}}));
$("logout").onclick=run($("logout"),async()=>{try{await api("logout",{token:state.accountToken});}finally{reset();notice("当前页面凭据已清除。");}});
$("device-form").addEventListener("submit",run($("use-device"),async()=>{const token=$("device-token").value;$("device-token").value="";if(!/^d1_[A-Za-z0-9_-]{43}$/.test(token))throw new Error("设备令牌格式不正确。");state.deviceToken=token;await sessions();$("refresh-sessions").disabled=false;notice("已读取当前设备的会话协调状态。");}));
$("refresh-devices").onclick=run($("refresh-devices"),()=>devices());$("more-devices").onclick=run($("more-devices"),()=>devices(true));
$("refresh-sessions").onclick=run($("refresh-sessions"),()=>sessions());$("more-sessions").onclick=run($("more-sessions"),()=>sessions(true));
window.addEventListener("pagehide",reset);
