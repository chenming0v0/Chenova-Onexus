// SPDX-License-Identifier: AGPL-3.0-only
import { objectId } from "./crypto";
import { openapiYaml } from "./openapi";
import { ApiError,fail,json } from "./errors";
import { dispatch,match } from "./router";
import { maintain } from "./maintenance";
import type { Bindings } from "./types";
export default {
  async fetch(request:Request,env:Bindings):Promise<Response> {
    const requestId=objectId(),url=new URL(request.url);let response:Response,allowedOrigin:string|undefined;
    try {
      const configured=new URL(env.PUBLIC_ORIGIN);
      if(configured.protocol!=="https:"||configured.origin!==env.PUBLIC_ORIGIN)fail(503,"FEATURE_UNAVAILABLE","服务 HTTPS origin 配置无效。");
      if(url.protocol!=="https:"||url.origin!==configured.origin)fail(400,"INVALID_REQUEST","请使用配置的 HTTPS 地址。");
      const origin=request.headers.get("origin");
      const allowed=(env.CORS_ORIGINS||"").split(",").map(x=>x.trim()).filter(Boolean);
      if(origin) {
        if(origin!==url.origin&&!allowed.includes(origin))fail(403,"FORBIDDEN","浏览器来源未获允许。");
        allowedOrigin=origin;
      }
      if(request.headers.has("upgrade"))fail(400,"INVALID_REQUEST");
      if(request.method==="OPTIONS") {
        const method=request.headers.get("access-control-request-method")||"";
        const requested=(request.headers.get("access-control-request-headers")||"").toLowerCase().split(",").map(x=>x.trim()).filter(Boolean);
        if(!origin||!match(method,url.pathname)||requested.some(x=>!["authorization","content-type","idempotency-key"].includes(x)))fail(403,"FORBIDDEN");
        response=new Response(null,{status:204,headers:{"Access-Control-Allow-Methods":method,"Access-Control-Allow-Headers":"Authorization, Content-Type, Idempotency-Key","Access-Control-Max-Age":"600"}});
      } else if(request.method==="GET"&&url.pathname==="/openapi.yaml") {
        response=new Response(openapiYaml,{headers:{"Content-Type":"application/yaml; charset=utf-8"}});
      } else response=await dispatch({env,request,url,requestId,get now(){return Math.floor(Date.now()/1000);}});
    } catch(error) {
      const e=error instanceof ApiError?error:new ApiError(500,"INTERNAL_ERROR","服务内部错误。");
      response=json({error:{code:e.code,message:e.message,request_id:requestId,...(e.retry?{retry_after_seconds:e.retry}:{})}},e.status);
      if(e.status===401)response.headers.set("WWW-Authenticate",'Bearer realm="onexus"');
      if(e.retry)response.headers.set("Retry-After",String(e.retry));
    }
    response.headers.set("Cache-Control","no-store");response.headers.set("X-Request-Id",requestId);
    response.headers.set("X-Content-Type-Options","nosniff");response.headers.set("Vary","Origin");
    if(allowedOrigin) {response.headers.set("Access-Control-Allow-Origin",allowedOrigin);response.headers.set("Access-Control-Expose-Headers","X-Request-Id, Retry-After, WWW-Authenticate");}
    return response;
  },
  async scheduled(_controller:ScheduledController,env:Bindings) {await maintain(env);}
};
