// SPDX-License-Identifier: AGPL-3.0-only
import { operations } from "./operations.js";
const $=id=>document.getElementById(id);
const profiles=new Set();
const state={origin:"",accountToken:"",deviceToken:"",epoch:0,devicesCursor:null,sessionsCursor:null,capabilities:null};
const labels={accounts:"账号",devices:"设备",signaling_mailbox:"信令协调",punch:"打洞服务",relay:"中继",admin:"管理员",e2ee_handshake:"端到端握手",media:"媒体"};
const statusNames={pending:"等待批准",accepted:"已批准协调",rejected:"已拒绝",closed:"已关闭",expired:"已过期"};
function notice(message,error=false){$("notice").textContent=message;$("notice").classList.toggle("error",error);}
function node(tag,text,className){const n=document.createElement(tag);if(text!==undefined)n.textContent=text;if(className)n.className=className;return n;}
const busy=new Set();
function syncButtons(){
  const c=state.capabilities;
  const available={login:c?.features.accounts,register:c?.features.accounts&&c.registration_mode!=="closed","use-device":c?.features.signaling_mailbox,"refresh-relay":!!c,"refresh-devices":!!state.accountToken,"more-devices":!!state.accountToken,"refresh-sessions":!!state.deviceToken,"more-sessions":!!state.deviceToken};
  for(const [id,enabled] of Object.entries(available))$(id).disabled=!enabled||busy.has($(id));
}
function clearRelay(){$("relay-credential").textContent="";$("relay-secret").hidden=true;}
function reset(){clearRelay();$("invite-code").value="";state.epoch++;state.accountToken="";state.deviceToken="";state.devicesCursor=null;state.sessionsCursor=null;$("password").value="";$("device-token").value="";$("account-state").textContent="未登录";$("login-form").hidden=false;$("logout").hidden=true;$("refresh-devices").disabled=true;$("refresh-sessions").disabled=true;$("more-devices").hidden=true;$("more-sessions").hidden=true;$("devices").replaceChildren(node("p","登录后可查看设备身份与在线状态。","empty"));$("sessions").replaceChildren(node("p","尚未选择设备身份。","empty"));syncButtons();}
async function api(operation,{token,body,id,cursor}={}){
  const spec=operations[operation];let path=spec.path;if(id)path=path.replace("{device_id}",encodeURIComponent(id)).replace("{session_id}",encodeURIComponent(id));
  const url=new URL(path,state.origin);if(cursor)url.searchParams.set("cursor",cursor);
  const headers={};if(token)headers.Authorization=`Bearer ${token}`;if(body!==undefined)headers["Content-Type"]="application/json";
  const epoch=state.epoch;
  const response=await fetch(url,{method:spec.method,headers,body:body===undefined?undefined:JSON.stringify(body),credentials:"omit",cache:"no-store",redirect:"error",referrerPolicy:"no-referrer",signal:AbortSignal.timeout(15000)});
  if(epoch!==state.epoch)throw Object.assign(new Error("服务或身份已切换，请重试。"),{name:"StaleProfile"});
  const result=response.status===204?undefined:await response.json();
  if(epoch!==state.epoch)throw Object.assign(new Error("服务或身份已切换，请重试。"),{name:"StaleProfile"});
  if(!response.ok)throw new Error(`${result?.error?.message||"服务请求失败"}（${result?.error?.code||response.status}）`);
  return result;
}
function run(button,action){return async event=>{event?.preventDefault();if(button.disabled)return;busy.add(button);button.disabled=true;try{await action();}catch(error){if(error.name!=="StaleProfile")notice(error.message,true);}finally{busy.delete(button);button.disabled=false;syncButtons();}};}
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
  for(const session of data.items){const card=node("article",undefined,"item");card.append(node("strong",statusNames[session.state]||session.state),node("p",`会话 ${session.session_id} · ${session.requested_grant==="media_session"?"媒体授权":"诊断"}`),node("p",`修订 ${session.revision} · ${new Date(session.expires_at*1000).toLocaleString("zh-CN")} 到期`));
    if(session.requested_grant==="media_session"){
      const actions=node("div",undefined,"actions");
      if(session.state==="accepted"&&session.media_lease){
        const issue=node("button","获取本端TURN凭据","secondary");issue.onclick=run(issue,async()=>{clearRelay();const value=await api("get_relay_credentials",{token:state.deviceToken,id:session.session_id,body:{expected_grant:"media_session"}});$("relay-credential").textContent=JSON.stringify(value,null,2);$("relay-secret").hidden=false;notice("已取得本端临时凭据。媒体期限仍由双方会话续租决定。");});actions.append(issue);
      }
      const revoke=node("button","撤销本端中继","secondary danger");revoke.onclick=run(revoke,async()=>{await api("revoke_relay_credentials",{token:state.deviceToken,id:session.session_id});clearRelay();notice("本端中继凭据和分配已撤销。");});actions.append(revoke);
      const stop=node("button","撤销媒体授权","secondary danger");stop.onclick=run(stop,async()=>{if(!confirm("结束这次媒体授权并关闭双方中继？"))return;await api("revoke_session_lease",{token:state.deviceToken,id:session.session_id});clearRelay();await sessions();notice("媒体授权已撤销。");});actions.append(stop);card.append(actions);
    }$("sessions").append(card);}
  if(!$("sessions").children.length)$("sessions").append(node("p","当前设备没有保留中的会话。","empty"));state.sessionsCursor=data.next_cursor;$("more-sessions").hidden=!data.next_cursor;
}
$("api-url").value=location.protocol==="https:"?location.origin:"";
async function connect(text){
  let url;try{url=new URL(text);if(url.protocol!=="https:"||url.username||url.password||url.search||url.hash||url.pathname!=="/")throw Error();}catch{notice("请输入不含路径或凭据的 HTTPS 服务地址。",true);return;}
  state.capabilities=null;reset();state.origin=url.origin;const epoch=state.epoch;
  $("relay-registry").replaceChildren();$("relay-config").textContent="读取中继配置中";$("features").replaceChildren();$("connection").textContent="连接中";$("connection").classList.remove("ok");$("server-detail").textContent="正在检查服务";
  try{
    const data=await api("get_capabilities");
    await relay();
    if(epoch!==state.epoch)return;
    state.capabilities=data;$("connection").textContent="控制面已连接";$("connection").classList.add("ok");
    $("server-detail").textContent=`${data.implementation==="cf_edge"?"Cloudflare 控制面":"自建控制面"} · 注册${{open:"开放",invite:"需要邀请码",closed:"已关闭"}[data.registration_mode]} · ${data.contract_version}`;
    for(const [name,value] of Object.entries(data.features))$("features").append(node("span",`${labels[name]||name} · ${value?"可用":"未启用"}`,value?"available":""));
    if(!profiles.has(state.origin)){profiles.add(state.origin);const option=node("option",state.origin);option.value=state.origin;$("profiles").append(option);}$("profiles").value=state.origin;
    notice("服务能力已更新，可以登录账号。");
  }catch(error){if(epoch===state.epoch){$("connection").textContent="连接失败";notice(error.message,true);}}
  finally{syncButtons();}
}
$("server-form").addEventListener("submit",event=>{event.preventDefault();connect($("api-url").value);});
$("login-form").addEventListener("submit",run($("login"),async()=>{try{const data=await api("login",{body:{username:$("username").value,password:$("password").value}});state.accountToken=data.access_token;$("account-state").textContent=data.account.username;$("login-form").hidden=true;$("logout").hidden=false;$("refresh-devices").disabled=false;await devices();notice("已登录，设备列表已更新。");}finally{$("password").value="";}}));
$("logout").onclick=run($("logout"),async()=>{const request=api("logout",{token:state.accountToken});reset();notice("当前页面凭据已清除。");await request.catch(()=>{});});
$("device-form").addEventListener("submit",run($("use-device"),async()=>{const token=$("device-token").value;$("device-token").value="";if(!/^d1_[A-Za-z0-9_-]{43}$/.test(token))throw new Error("设备令牌格式不正确。");state.epoch++;clearRelay();state.sessionsCursor=null;$("more-sessions").hidden=true;$("sessions").replaceChildren();state.deviceToken=token;await sessions();$("refresh-sessions").disabled=false;notice("已读取当前设备的会话协调状态。");}));
$("refresh-devices").onclick=run($("refresh-devices"),()=>devices());$("more-devices").onclick=run($("more-devices"),()=>devices(true));
$("refresh-sessions").onclick=run($("refresh-sessions"),()=>sessions());$("more-sessions").onclick=run($("more-sessions"),()=>sessions(true));
window.addEventListener("pagehide",reset);

async function relay(){
  const [config,registry]=await Promise.all([api("get_relay_config"),api("get_relay_registry")]);
  $("relay-config").textContent=config.enabled?`TURN/UDP 已启用 · ${config.urls.join("、")} · 每设备 ${config.max_allocations_per_device} 个分配 · 双向合计 ${config.bytes_per_second_per_device} 字节/秒 · 分配默认 ${config.allocation_lifetime_seconds} 秒` : "本实例未启用中继。公益CF只提供信令与未校验注册表。";
  $("relay-registry").replaceChildren();
  for(const entry of registry.items){const card=node("article",undefined,"item");card.append(node("h3",entry.label),node("p","未校验"),node("code",entry.https_origin),node("p",entry.turn_urls.join("、")));const choose=node("button","选择此服务器","secondary");choose.onclick=()=>{$("api-url").value=entry.https_origin;connect(entry.https_origin);};card.append(choose);$("relay-registry").append(card);}
  if(!registry.items.length)$("relay-registry").append(node("p","暂无发布的条目。","empty"));
}
function registrationError(username,password){
  if(!/^[a-z0-9_]{3,32}$/.test(username))return "用户名须为 3–32 位小写英文字母、数字或下划线。";
  if([...password].length<10||[...password].length>128)return "密码须为 10–128 位。";
  if(!/[A-Z]/.test(password)||!/[a-z]/.test(password)||!/[\x21-\x2F\x3A-\x40\x5B-\x60\x7B-\x7E]/.test(password))return "密码须包含大写字母、小写字母和英文符号（如 .、!）；空格不算符号。";
  return null;
}
$("register").onclick=run($("register"),async()=>{const error=registrationError($("username").value,$("password").value);if(error)throw new Error(error);try{await api("register_account",{body:{username:$("username").value,password:$("password").value,...($("invite-code").value?{invite_code:$("invite-code").value}:{})}});notice("本实例账号已创建，请登录。");}finally{$("password").value="";$("invite-code").value="";}});
$("refresh-relay").onclick=run($("refresh-relay"),relay);
$("clear-relay-secret").onclick=clearRelay;
$("profiles").onchange=()=>{if($("profiles").value){$("api-url").value=$("profiles").value;connect($("profiles").value);}};
