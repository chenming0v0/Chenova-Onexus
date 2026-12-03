// SPDX-License-Identifier: AGPL-3.0-only
import { env } from "cloudflare:workers";
import { beforeEach, expect, it } from "vitest";
import { b64, decode, objectId, random, sha } from "../src/crypto";
import worker from "../src/index";
import { maintain } from "../src/maintenance";
import { account, api, clearRates, device, expireToken } from "./helpers";

const base = "/v0/auth/qr_login";
const deviceName = "书房的电脑";
const now = () => Math.floor(Date.now() / 1000);
const countSessions = (id: string) => env.DB.prepare(`SELECT COUNT(*) AS n FROM credentials
  WHERE account_id=? AND device_id IS NULL AND expires_at>?`).bind(id, now()).first<number>("n");

type QrRequest = {
  request_id: string;
  claim_secret: string;
  verification_code: string;
  expires_at: number;
  poll_interval_seconds: number;
};
async function create(name = deviceName): Promise<QrRequest> {
  const response = await api("POST", base, undefined, { device_name: name });
  expect(response.status).toBe(201);
  return response.value;
}
function approve(request: QrRequest, user: { id: string; token: string }, code = request.verification_code) {
  return api("POST", `${base}/${request.request_id}/approve`, user.token, { account_id: user.id, verification_code: code });
}
function claim(request: QrRequest, action: "poll" | "cancel", secret = request.claim_secret) {
  return api("POST", `${base}/${request.request_id}/${action}`, undefined, { claim_secret: secret });
}
function expectError(response: Awaited<ReturnType<typeof api>>, status: number, code: string) {
  expect(response.status).toBe(status);
  expect(response.value.error.code).toBe(code);
}

beforeEach(clearRates);

it("只把私密领取凭据交给电脑，预览后批准并签发独立账号会话", async () => {
  const phone = await account();
  const start = now();
  const request = await create();
  expect(request.expires_at).toBeGreaterThanOrEqual(start + 180);
  expect(request.expires_at).toBeLessThanOrEqual(now() + 180);
  expect(request.poll_interval_seconds).toBe(5);
  expect(request.verification_code).toMatch(/^\d{6}$/);
  const stored = await env.DB.prepare("SELECT * FROM qr_login_requests WHERE request_id=?").bind(request.request_id).first();
  expect(stored).toMatchObject({ claim_hash: await sha(decode(request.claim_secret, 32)), state: "pending" });
  expect(JSON.stringify(stored)).not.toContain(request.claim_secret);
  expect((await claim(request, "poll")).value).toEqual({ state: "pending" });

  const current = (await api("GET", "/v0/account", phone.token)).value;
  const preview = await api("GET", `${base}/${request.request_id}`, phone.token);
  expect(preview.status).toBe(200);
  expect(preview.value).toEqual({
    request_id: request.request_id, device_name: deviceName, verification_code: request.verification_code,
    expires_at: request.expires_at, account: current,
  });
  expect((await approve(request, phone)).value).toEqual({ state: "approved" });
  expectError(await api("GET", `${base}/${request.request_id}`, phone.token), 409, "STATE_CONFLICT");
  expectError(await approve(request, phone), 409, "STATE_CONFLICT");

  const calledAt = now();
  const result = await claim(request, "poll");
  expect(result.status).toBe(200);
  expect(result.value.state).toBe("complete");
  const login = result.value.login;
  expect(login.token_type).toBe("Bearer");
  expect(login.expires_at).toBeGreaterThanOrEqual(calledAt + 86400);
  expect(login.expires_at).toBeLessThanOrEqual(now() + 86400);
  expect(login.account).toEqual(current);
  expect(login.access_token).not.toBe(phone.token);
  expect(await countSessions(phone.id)).toBe(2);
  expectError(await claim(request, "poll"), 410, "CHALLENGE_EXPIRED");
  expectError(await claim(request, "cancel"), 410, "CHALLENGE_EXPIRED");
  expect((await api("POST", "/v0/auth/logout", phone.token)).status).toBe(204);
  expect((await api("GET", "/v0/account", login.access_token)).value).toEqual(current);
});

it("只有官方账号可以预览和批准，切换账号或核对码不符时仍待确认", async () => {
  const phone = await account();
  const other = await account();
  const registered = await device(phone.token);
  const request = await create();
  const path = `${base}/${request.request_id}`;
  const input = { account_id: phone.id, verification_code: request.verification_code };
  expectError(await api("GET", path), 401, "UNAUTHENTICATED");
  expectError(await api("POST", `${path}/approve`, undefined, input), 401, "UNAUTHENTICATED");
  expectError(await api("GET", path, registered.token), 403, "FORBIDDEN");
  expectError(await api("POST", `${path}/approve`, registered.token, input), 403, "FORBIDDEN");
  expect((await api("GET", path, phone.token)).status).toBe(200);
  expectError(await approve(request, { id: phone.id, token: other.token }), 409, "STATE_CONFLICT");
  const wrongCode = request.verification_code === "000000" ? "000001" : "000000";
  expectError(await approve(request, phone, wrongCode), 409, "STATE_CONFLICT");
  expect((await claim(request, "poll")).value).toEqual({ state: "pending" });
});

it("拒绝无效请求 ID、领取凭据、控制字符与不合契约的字段", async () => {
  for (const name of ["", "长".repeat(65), "电脑\n", "电脑\u0000", "电脑\u0085"]) {
    expectError(await api("POST", base, undefined, { device_name: name }), 400, "INVALID_REQUEST");
  }
  expectError(await api("POST", base, undefined, { device_name: deviceName, account_id: objectId() }), 400, "INVALID_REQUEST");
  const request = await create("🖥".repeat(64));
  const wrong = b64(random(32));
  expectError(await claim(request, "poll", wrong), 404, "NOT_FOUND");
  expectError(await claim(request, "cancel", wrong), 404, "NOT_FOUND");
  expectError(await claim(request, "poll", "bad"), 404, "NOT_FOUND");
  expectError(await claim(request, "poll", `${request.claim_secret}=`), 404, "NOT_FOUND");
  expectError(await claim({ ...request, request_id: "0".repeat(32) }, "poll"), 404, "NOT_FOUND");
  expectError(await claim({ ...request, request_id: objectId() }, "poll"), 404, "NOT_FOUND");
  expect((await claim(request, "poll")).value).toEqual({ state: "pending" });
});

it("同一 IP 并发创建每分钟最多五次，自建模式没有扫码登录入口", async () => {
  const rejected = await worker.fetch(new Request(`https://onexus.test${base}`, {
    method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ device_name: deviceName }),
  }), { ...env, DEPLOYMENT_MODE: "self_hosted" });
  expect(rejected.status).toBe(404);
  const results = await Promise.all(Array.from({ length: 6 }, () => api("POST", base, undefined, { device_name: deviceName })));
  expect(results.filter(result => result.status === 201)).toHaveLength(5);
  expectError(results.find(result => result.status !== 201)!, 429, "RATE_LIMITED");
});

it("过期后各入口拒绝操作，维护回收过期请求并保留有效请求", async () => {
  const phone = await account();
  const expired = await create();
  const active = await create();
  const time = now();
  await env.DB.prepare("UPDATE qr_login_requests SET expires_at=? WHERE request_id=?").bind(time, expired.request_id).run();
  expectError(await api("GET", `${base}/${expired.request_id}`, phone.token), 410, "CHALLENGE_EXPIRED");
  expectError(await approve(expired, phone), 410, "CHALLENGE_EXPIRED");
  expectError(await claim(expired, "poll"), 410, "CHALLENGE_EXPIRED");
  expectError(await claim(expired, "cancel"), 410, "CHALLENGE_EXPIRED");
  await maintain(env, time);
  expectError(await claim(expired, "poll"), 404, "NOT_FOUND");
  expect((await claim(active, "poll")).value).toEqual({ state: "pending" });
});

it("取消待确认请求后不能再批准、领取或再次取消", async () => {
  const phone = await account();
  const request = await create();
  expect((await claim(request, "cancel")).value).toEqual({ state: "cancelled" });
  expectError(await approve(request, phone), 409, "STATE_CONFLICT");
  expectError(await claim(request, "poll"), 409, "STATE_CONFLICT");
  expectError(await claim(request, "cancel"), 409, "STATE_CONFLICT");
  expect(await countSessions(phone.id)).toBe(1);
});

it("同一已批准请求的并发领取只能发放一个账号会话", async () => {
  const phone = await account();
  const request = await create();
  expect((await approve(request, phone)).status).toBe(200);
  const results = await Promise.all([claim(request, "poll"), claim(request, "poll")]);
  expect(results.map(result => result.status).sort()).toEqual([200, 410]);
  expectError(results.find(result => result.status === 410)!, 410, "CHALLENGE_EXPIRED");
  expect(results.find(result => result.status === 200)!.value.state).toBe("complete");
  expect(await countSessions(phone.id)).toBe(2);
});

it("取消与领取竞争时只能有一个事务成功", async () => {
  const phone = await account();
  const request = await create();
  expect((await approve(request, phone)).status).toBe(200);
  const [poll, cancel] = await Promise.all([claim(request, "poll"), claim(request, "cancel")]);
  if (poll.status === 200) {
    expect(poll.value.state).toBe("complete");
    expectError(cancel, 410, "CHALLENGE_EXPIRED");
    expect(await countSessions(phone.id)).toBe(2);
  } else {
    expectError(poll, 409, "STATE_CONFLICT");
    expect(cancel.status).toBe(200);
    expect(cancel.value).toEqual({ state: "cancelled" });
    expect(await countSessions(phone.id)).toBe(1);
  }
});

it.each(["logout", "expire", "suspend"])("领取时重新检查审批凭据及账号状态（%s）", async change => {
  const phone = await account();
  const request = await create();
  expect((await approve(request, phone)).status).toBe(200);
  if (change === "logout") expect((await api("POST", "/v0/auth/logout", phone.token)).status).toBe(204);
  if (change === "expire") await expireToken(phone.token);
  if (change === "suspend") await env.DB.prepare("UPDATE accounts SET state='suspended' WHERE account_id=?").bind(phone.id).run();
  const before = await countSessions(phone.id);
  expectError(await claim(request, "poll"), 409, "STATE_CONFLICT");
  expect(await countSessions(phone.id)).toBe(before);
});

it("并发请求共享密码登录的账号令牌配额，配额失败不会消费请求", async () => {
  const phone = await account();
  const time = now();
  const hashes = Array.from({ length: 18 }, () => objectId() + objectId());
  await env.DB.batch(hashes.map(hash => env.DB.prepare(`INSERT INTO credentials(token_hash,account_id,expires_at,created_at)
    VALUES(?,?,?,?)`).bind(hash, phone.id, time + 600, time)));
  const requests = [await create(), await create()];
  for (const request of requests) expect((await approve(request, phone)).status).toBe(200);
  const results = await Promise.all(requests.map(request => claim(request, "poll")));
  expect(results.map(result => result.status).sort()).toEqual([200, 429]);
  const blocked = results.findIndex(result => result.status === 429);
  expectError(results[blocked], 429, "QUOTA_EXCEEDED");
  expect(await countSessions(phone.id)).toBe(20);
  expectError(await api("POST", "/v0/auth/login", undefined, { username: phone.username, password: phone.password }), 429, "QUOTA_EXCEEDED");
  await env.DB.prepare("UPDATE credentials SET expires_at=0 WHERE token_hash=?").bind(hashes[0]).run();
  const retry = await claim(requests[blocked], "poll");
  expect(retry.status).toBe(200);
  expect(retry.value.state).toBe("complete");
  expect(await countSessions(phone.id)).toBe(20);
});
