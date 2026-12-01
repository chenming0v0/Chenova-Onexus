// SPDX-License-Identifier: AGPL-3.0-only
import { env } from "cloudflare:workers";
import { it, expect, beforeEach, afterEach, vi } from "vitest";
import worker from "../src/index";
import { api, clearRates, device, pair, create, responseSchema } from "./helpers";
import { b64, bytes, decode, objectId } from "../src/crypto";
import { maintain } from "../src/maintenance";
import type { Bindings } from "../src/types";

const SECRET = b64(new Uint8Array(32).fill(7));
const ENDPOINTS = [{ host: "stun.example.invalid", port: 3478, transport: "udp" }];
const PROBE = "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo";

beforeEach(clearRates);
afterEach(() => vi.restoreAllMocks());

type Extra = Record<string, unknown>;

async function call(method: string, path: string, token: string, data: unknown, extra: Extra = {}) {
  const response = await worker.fetch(new Request(`https://onexus.test${path}`, {
    method,
    headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json", "CF-Connecting-IP": "192.0.2.1" },
    body: JSON.stringify(data)
  }), { ...env, PUBLIC_CONFIG: undefined, PUNCH_UDP_ENDPOINTS: undefined, PUNCH_TICKET_SECRET: undefined, ...extra } as Bindings);
  const value = await response.json() as any;
  responseSchema(method, path, response, value);
  return { status: response.status, value };
}

async function accepted() {
  const { source, target } = await pair();
  const created = await create(source, target);
  if (created.status !== 201) throw new Error(`create ${created.status} ${JSON.stringify(created.value)}`);
  const session = created.value;
  const approved = await api("POST", `/v0/sessions/${session.session_id}/accept`, target.token, { expected_revision: 1 }, objectId());
  if (approved.status !== 200) throw new Error(`accept ${approved.status} ${JSON.stringify(approved.value)}`);
  return { source, target, id: session.session_id as string };
}

async function ticketOf(ticket: string) {
  const [prefix, payload, mac] = ticket.split(".");
  expect(prefix).toBe("p1");
  const text = new TextDecoder().decode(new Uint8Array(Buffer.from(payload, "base64url")));
  const key = await crypto.subtle.importKey("raw", decode(SECRET), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const expected = new Uint8Array(await crypto.subtle.sign("HMAC", key, bytes(`onexus/punch/v1\0${text}`)));
  expect(Buffer.from(expected).toString("base64url")).toBe(mac);
  return JSON.parse(text);
}

it("未配置打洞服务与密钥时诚实返回 503，能力保持 false", async () => {
  const { source, id } = await accepted();
  const result = await call("POST", `/v0/sessions/${id}/punch_grants`, source.token, { probe_public_key: PROBE });
  expect(result.status).toBe(503);
  expect(result.value.error.code).toBe("PUNCH_UNAVAILABLE");
  expect((await api("GET", "/v0/capabilities")).value.features.punch).toBe(false);
});

it("只有端点没有密钥仍然 503", async () => {
  const { source, id } = await accepted();
  const result = await call("POST", `/v0/sessions/${id}/punch_grants`, source.token,
    { probe_public_key: PROBE }, { PUNCH_UDP_ENDPOINTS: JSON.stringify(ENDPOINTS) });
  expect(result.status).toBe(503);
  expect(result.value.error.code).toBe("PUNCH_UNAVAILABLE");
});

it("未批准的会话不能申请", async () => {
  const { source, target } = await pair();
  const session = (await create(source, target)).value;
  const result = await call("POST", `/v0/sessions/${session.session_id}/punch_grants`, source.token,
    { probe_public_key: PROBE }, { PUNCH_UDP_ENDPOINTS: JSON.stringify(ENDPOINTS), PUNCH_TICKET_SECRET: SECRET });
  expect(result.status).toBe(409);
  expect(result.value.error.code).toBe("STATE_CONFLICT");
});

it("已批准会话签发 30 秒授权票据且永不带中继权限", async () => {
  const { source, target, id } = await accepted();
  const extra = { PUNCH_UDP_ENDPOINTS: JSON.stringify(ENDPOINTS), PUNCH_TICKET_SECRET: SECRET };
  const now = Math.floor(Date.now() / 1000);
  const result = await call("POST", `/v0/sessions/${id}/punch_grants`, source.token, { probe_public_key: PROBE }, extra);
  expect(result.status).toBe(200);
  expect(result.value.relay_allowed).toBe(false);
  expect(result.value.udp_endpoints).toEqual(ENDPOINTS);
  expect(result.value.expires_at - now).toBeLessThanOrEqual(30);
  expect(result.value.expires_at).toBeGreaterThanOrEqual(now);
  const payload = await ticketOf(result.value.ticket);
  expect(payload).toEqual({
    v: 1, sid: id, dev: source.id, peer: target.id, probe: PROBE, exp: result.value.expires_at, eps: ENDPOINTS
  });
  const capabilities = (await call("GET", "/v0/capabilities", source.token, undefined, extra)).value;
  expect(capabilities.features.punch).toBe(false);
  expect(capabilities.stun_endpoints).toEqual([]);
});

it("同一 30 秒窗口内重复申请得到逐字节相同的票据", async () => {
  const { source, id } = await accepted();
  const fixedNow = Date.now();
  vi.spyOn(Date, "now").mockReturnValue(fixedNow);
  const extra = { PUNCH_UDP_ENDPOINTS: JSON.stringify(ENDPOINTS), PUNCH_TICKET_SECRET: SECRET };
  const first = await call("POST", `/v0/sessions/${id}/punch_grants`, source.token, { probe_public_key: PROBE }, extra);
  const second = await call("POST", `/v0/sessions/${id}/punch_grants`, source.token, { probe_public_key: PROBE }, extra);
  expect(second.value.ticket).toBe(first.value.ticket);
  const other = await call("POST", `/v0/sessions/${id}/punch_grants`, source.token, { probe_public_key: SECRET }, extra);
  expect(other.value.ticket).not.toBe(first.value.ticket);
  vi.mocked(Date.now).mockReturnValue(fixedNow + 30000);
  const next = await call("POST", `/v0/sessions/${id}/punch_grants`, source.token, { probe_public_key: PROBE }, extra);
  expect(next.status).toBe(200);
  expect(next.value.ticket).not.toBe(first.value.ticket);
});

it("非会话参与设备看不到该会话", async () => {
  const { a } = await pair();
  const intruder = await device(a.token);
  const { source, target, id } = await accepted();
  const result = await call("POST", `/v0/sessions/${id}/punch_grants`, intruder.token, { probe_public_key: PROBE },
    { PUNCH_UDP_ENDPOINTS: JSON.stringify(ENDPOINTS), PUNCH_TICKET_SECRET: SECRET });
  expect(result.status).toBe(404);
});


it("只有有效密钥但没有端点不能签发", async () => {
  const { source, id } = await accepted();
  for (const config of [undefined, { stun_endpoints: ENDPOINTS }, { punch_endpoints: [] }]) {
    const result = await call("POST", `/v0/sessions/${id}/punch_grants`, source.token,
      { probe_public_key: PROBE }, { PUNCH_TICKET_SECRET: SECRET,
        PUBLIC_CONFIG: config ? { get: async () => config } : undefined });
    expect(result.status).toBe(503);
    expect(result.value.error.code).toBe("PUNCH_UNAVAILABLE");
  }
});

it("非规范或过短密钥不会签发且能力保持关闭", async () => {
  const { source, id } = await accepted();
  for (const key of ["invalid!", b64(new Uint8Array(31)), SECRET + "=", ""]) {
    const extra = { PUNCH_UDP_ENDPOINTS: JSON.stringify(ENDPOINTS), PUNCH_TICKET_SECRET: key };
    const result = await call("POST", `/v0/sessions/${id}/punch_grants`, source.token,
      { probe_public_key: PROBE }, extra);
    expect(result.status).toBe(503);
    expect(result.value.error.code).toBe("PUNCH_UNAVAILABLE");
    expect((await call("GET", "/v0/capabilities", source.token, undefined, extra)).value.features.punch).toBe(false);
  }
});

it("普通 STUN 与验票端点独立，损坏的 punch 配置不影响普通发现", async () => {
  const { source, id } = await accepted();
  const ordinary = [{ host: "plain.example.invalid", port: 3478, transport: "udp" }];
  const extra = { PUNCH_TICKET_SECRET: SECRET,
    PUBLIC_CONFIG: { get: async () => ({ stun_endpoints: ordinary, punch_endpoints: ENDPOINTS }) } };
  const grant = await call("POST", `/v0/sessions/${id}/punch_grants`, source.token,
    { probe_public_key: PROBE }, extra);
  expect(grant.status).toBe(200);
  expect(grant.value.udp_endpoints).toEqual(ENDPOINTS);
  for (const configured of [JSON.stringify(ENDPOINTS), "broken-json"]) {
    const caps = await call("GET", "/v0/capabilities", source.token, undefined,
      { ...extra, PUNCH_UDP_ENDPOINTS: configured });
    expect(caps.status).toBe(200);
    expect(caps.value.stun_endpoints).toEqual(ordinary);
    expect(caps.value.features.punch).toBe(false);
  }
});

it("准入过期并经维护清理后仍拒绝签票", async () => {
  const { source, id } = await accepted();
  const now = Math.floor(Date.now() / 1000);
  await env.DB.prepare("UPDATE sessions SET admission_expires_at=? WHERE session_id=?").bind(now - 1, id).run();
  const extra = { PUNCH_UDP_ENDPOINTS: JSON.stringify(ENDPOINTS), PUNCH_TICKET_SECRET: SECRET };
  const issue = () => call("POST", `/v0/sessions/${id}/punch_grants`, source.token,
    { probe_public_key: PROBE }, extra);
  expect((await issue()).status).toBe(410);
  await maintain(env, now);
  const current = await env.DB.prepare("SELECT state,admission_expires_at FROM sessions WHERE session_id=?").bind(id).first();
  expect(current).toMatchObject({ state: "accepted", admission_expires_at: null });
  const result = await issue();
  expect(result.status).toBe(410);
  expect(result.value.error.code).toBe("SESSION_EXPIRED");
});

it("多端点只返回能容纳的子集且票据内容一致", async () => {
  const { source, id } = await accepted();
  const configured = [10, 11, 12, 13].map(n => ({ host: `203.0.113.${n}`, port: 3478, transport: "udp" }));
  const result = await call("POST", `/v0/sessions/${id}/punch_grants`, source.token,
    { probe_public_key: PROBE }, { PUNCH_UDP_ENDPOINTS: JSON.stringify(configured), PUNCH_TICKET_SECRET: SECRET });
  expect(result.status).toBe(200);
  expect(result.value.udp_endpoints).toEqual(configured.slice(0, 1));
  expect((await ticketOf(result.value.ticket)).eps).toEqual(result.value.udp_endpoints);
  expect(20 + 4 + Math.ceil(Buffer.byteLength(result.value.ticket) / 4) * 4 + 8).toBeLessThanOrEqual(576);
});

it("所有端点均超出报文预算返回 503", async () => {
  const { source, id } = await accepted();
  const result = await call("POST", `/v0/sessions/${id}/punch_grants`, source.token,
    { probe_public_key: PROBE }, { PUNCH_UDP_ENDPOINTS: JSON.stringify([
      { host: "a".repeat(48) + ".example.invalid", port: 3478, transport: "udp" }
    ]), PUNCH_TICKET_SECRET: SECRET });
  expect(result.status).toBe(503);
  expect(result.value.error.code).toBe("PUNCH_UNAVAILABLE");
});
