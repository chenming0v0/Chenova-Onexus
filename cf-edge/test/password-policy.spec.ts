// SPDX-License-Identifier: AGPL-3.0-only
import { env } from "cloudflare:workers";
import { beforeEach,expect,it } from "vitest";
import { api,clearRates } from "./helpers";
import { b64,derive,objectId,random } from "../src/crypto";
import { RegistrationPassword,Password } from "./generated/validators";
beforeEach(clearRates);
const accepted=["Abcdefghi!","Abcdefghi.","Ab!"+"x".repeat(125),"Ab!"+"😀".repeat(7)," Abcdefg! "];
const rejected=["Abcdefgh!","Ab!"+"x".repeat(126),"abcdefghi!","ABCDEFGHI!","Abcdefghij","Abcdefghi ","Abcdefghi。"];
it.each(accepted)("注册与登录接受符合新规则的密码 %#",async password=>{
  expect(RegistrationPassword(password)).toBe(true);
  const username=`policy_${objectId().slice(0,16)}`;
  expect((await api("POST","/v0/auth/register",undefined,{username,password})).status).toBe(201);
  expect((await api("POST","/v0/auth/login",undefined,{username,password})).status).toBe(200);
  if(password.startsWith(" "))expect((await api("POST","/v0/auth/login",undefined,{username,password:password.trim()})).status).toBe(400);
});
it.each(rejected)("注册拒绝长度或字符类别不合规的密码 %#",async password=>{
  expect(RegistrationPassword(password)).toBe(false);
  const username=`policy_${objectId().slice(0,16)}`;
  const result=await api("POST","/v0/auth/register",undefined,{username,password});
  expect(result.status).toBe(400);expect(result.value.error.code).toBe("INVALID_REQUEST");
  expect(await env.DB.prepare("SELECT COUNT(*) AS n FROM accounts WHERE username=?").bind(username).first("n")).toBe(0);
});
it("已有弱密码账号仍通过真实散列登录",async()=>{
  const username=`legacy_${objectId().slice(0,16)}`,password="legacy-password-12",id=objectId(),salt=b64(random(16));
  expect(RegistrationPassword(password)).toBe(false);expect(Password(password)).toBe(true);
  await env.DB.prepare("INSERT INTO accounts(account_id,username,salt,password_hash,created_at) VALUES(?,?,?,?,?)")
    .bind(id,username,salt,await derive(password,salt),Math.floor(Date.now()/1000)).run();
  const login=await api("POST","/v0/auth/login",undefined,{username,password});
  expect(login.status).toBe(200);expect(login.value.account.account_id).toBe(id);
  expect((await api("POST","/v0/auth/login",undefined,{username,password:"another-old-password"})).status).toBe(401);
});
