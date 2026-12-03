// SPDX-License-Identifier: AGPL-3.0-only
import { authenticate,register,login,logout,account } from "./auth";
import { approveQrLogin,cancelQrLogin,createQrLogin,pollQrLogin,previewQrLogin } from "./qr-login";
import { challenge,registerDevice,listDevices,getDevice,updateDevice,revokeDevice,lease } from "./devices";
import { createSession,listSessions,getSession,decision,closeSession } from "./sessions";
import { renewSessionLease,revokeSessionLease } from "./media-lease";
import { publishCandidates } from "./candidates";
import { issuePunchGrant } from "./punch";
import { mailbox } from "./mailbox";
import { relayConfig,relayRegistry,relayCredentials,revokeRelayCredentials } from "./relay";
import { health,capabilities } from "./meta";
import { fail } from "./errors";
import { validate } from "./validation";
import { ip,rate } from "./rate";
import type { Context,Principal } from "./types";
interface Route {method:string;path:string;operationId:string;roles:Principal["kind"][];handler:(c:Context,id:string)=>Promise<Response>}
export const routes:Route[]=[
  {method:"GET",path:"/v0/relay/config",operationId:"get_relay_config",roles:[],handler:relayConfig},
  {method:"GET",path:"/v0/relay/registry",operationId:"get_relay_registry",roles:[],handler:relayRegistry},
  {method:"PUT",path:"/v0/sessions/{session_id}/relay",operationId:"get_relay_credentials",roles:["device"],handler:relayCredentials},
  {method:"DELETE",path:"/v0/sessions/{session_id}/relay",operationId:"revoke_relay_credentials",roles:["device"],handler:revokeRelayCredentials},
  {method:"GET",path:"/v0/health",operationId:"get_health",roles:[],handler:health},
  {method:"GET",path:"/v0/capabilities",operationId:"get_capabilities",roles:[],handler:capabilities},
  {method:"POST",path:"/v0/auth/register",operationId:"register_account",roles:[],handler:register},
  {method:"POST",path:"/v0/auth/login",operationId:"login",roles:[],handler:login},
  {method:"POST",path:"/v0/auth/qr_login",operationId:"create_qr_login",roles:[],handler:createQrLogin},
  {method:"GET",path:"/v0/auth/qr_login/{request_id}",operationId:"preview_qr_login",roles:["account"],handler:previewQrLogin},
  {method:"POST",path:"/v0/auth/qr_login/{request_id}/approve",operationId:"approve_qr_login",roles:["account"],handler:approveQrLogin},
  {method:"POST",path:"/v0/auth/qr_login/{request_id}/poll",operationId:"poll_qr_login",roles:[],handler:pollQrLogin},
  {method:"POST",path:"/v0/auth/qr_login/{request_id}/cancel",operationId:"cancel_qr_login",roles:[],handler:cancelQrLogin},
  {method:"POST",path:"/v0/auth/logout",operationId:"logout",roles:["account"],handler:logout},
  {method:"GET",path:"/v0/account",operationId:"get_account",roles:["account"],handler:account},
  {method:"POST",path:"/v0/device_challenges",operationId:"create_device_challenge",roles:["account"],handler:challenge},
  {method:"POST",path:"/v0/devices",operationId:"register_device",roles:["account"],handler:registerDevice},
  {method:"GET",path:"/v0/devices",operationId:"list_devices",roles:["account","device"],handler:listDevices},
  {method:"GET",path:"/v0/devices/{device_id}",operationId:"get_device",roles:["account","device"],handler:getDevice},
  {method:"PATCH",path:"/v0/devices/{device_id}",operationId:"update_device",roles:["account"],handler:updateDevice},
  {method:"DELETE",path:"/v0/devices/{device_id}",operationId:"revoke_device",roles:["account"],handler:revokeDevice},
  {method:"PUT",path:"/v0/devices/{device_id}/lease",operationId:"renew_device_lease",roles:["device"],handler:lease},
  {method:"GET",path:"/v0/mailbox",operationId:"poll_mailbox",roles:["device"],handler:mailbox},
  {method:"POST",path:"/v0/sessions",operationId:"create_session",roles:["device"],handler:createSession},
  {method:"GET",path:"/v0/sessions",operationId:"list_sessions",roles:["device"],handler:listSessions},
  {method:"GET",path:"/v0/sessions/{session_id}",operationId:"get_session",roles:["device"],handler:getSession},
  {method:"POST",path:"/v0/sessions/{session_id}/accept",operationId:"accept_session",roles:["device"],handler:(c,id)=>decision(c,id,true)},
  {method:"POST",path:"/v0/sessions/{session_id}/reject",operationId:"reject_session",roles:["device"],handler:(c,id)=>decision(c,id,false)},
  {method:"PUT",path:"/v0/sessions/{session_id}/candidates",operationId:"publish_candidates",roles:["device"],handler:publishCandidates},
  {method:"PUT",path:"/v0/sessions/{session_id}/lease",operationId:"renew_session_lease",roles:["device"],handler:renewSessionLease},
  {method:"DELETE",path:"/v0/sessions/{session_id}/lease",operationId:"revoke_session_lease",roles:["device"],handler:revokeSessionLease},
  {method:"POST",path:"/v0/sessions/{session_id}/punch_grants",operationId:"issue_punch_grant",roles:["device"],handler:issuePunchGrant},
  {method:"POST",path:"/v0/sessions/{session_id}/close",operationId:"close_session",roles:["device"],handler:closeSession}
];
export function match(method:string,path:string) {
  for(const route of routes) {
    if(route.method!==method)continue;
    const capture=new RegExp(`^${route.path.replace(/\{[^}]+\}/g,"([^/]+)")}$`).exec(path);
    if(capture)return {route,id:capture[1]||""};
  }
}
export async function dispatch(c:Context) {
  const found=match(c.request.method,c.url.pathname);if(!found)fail(404,"NOT_FOUND");
  const {route,id}=found;
  if(c.env.DEPLOYMENT_MODE==="self_hosted"&&route.path.startsWith("/v0/auth/qr_login"))fail(404,"NOT_FOUND");
  if(route.roles.length)await authenticate(c,route.roles);
  else await rate(c,`public:${ip(c)}`,60,60);
  if(id)validate(route.path.includes("{device_id}")?"DeviceId":"ObjectId",id,route.path.includes("{request_id}")?404:400);
  if(!["list_devices","list_sessions","poll_mailbox"].includes(route.operationId)&&c.url.search)fail(400,"INVALID_REQUEST");
  return route.handler(c,id);
}
