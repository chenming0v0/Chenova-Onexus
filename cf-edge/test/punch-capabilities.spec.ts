// SPDX-License-Identifier: AGPL-3.0-only
import { env } from "cloudflare:workers";
import { afterEach, beforeEach, expect, it } from "vitest";
import worker from "../src/index";
import { b64, bytes, decode, objectId } from "../src/crypto";
import type { Bindings, UdpEndpoint } from "../src/types";
import { api, clearRates, create, pair, responseSchema } from "./helpers";

const SECRET = b64(new Uint8Array(32).fill(7));
const ENDPOINTS: UdpEndpoint[] = [{ host: "203.0.113.10", port: 3478, transport: "udp" }];
const ORDINARY: UdpEndpoint[] = [{ host: "plain.example.invalid", port: 19302, transport: "udp" }];
const PROBE = "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo";
const CONFIG = { PUNCH_UDP_ENDPOINTS: JSON.stringify(ENDPOINTS), PUNCH_TICKET_SECRET: SECRET };

beforeEach(async () => {
  await clearRates();
  await env.PUBLIC_CONFIG.delete("public");
});
afterEach(async () => { await env.PUBLIC_CONFIG.delete("public"); });

async function call(method: string, path: string, extra: Partial<Bindings>, token?: string, data?: unknown) {
  const response = await worker.fetch(new Request(`https://onexus.test${path}`, {
    method,
    headers: { "CF-Connecting-IP": "192.0.2.1", "Content-Type": "application/json",
      ...(token ? { Authorization: `Bearer ${token}` } : {}) },
    body: data === undefined ? undefined : JSON.stringify(data)
  }), { ...env, PUBLIC_CONFIG: undefined, PUNCH_ENABLED: undefined,
    PUNCH_UDP_ENDPOINTS: undefined, PUNCH_TICKET_SECRET: undefined, ...extra } as Bindings);
  const value = await response.json() as any;
  responseSchema(method, path, response, value);
  expect(response.headers.get("Cache-Control")).toBe("no-store");
  expect(JSON.stringify(value)).not.toContain(SECRET);
  return { status: response.status, value };
}

async function capabilities(extra: Partial<Bindings> = {}, enabled = false, ordinary: UdpEndpoint[] = []) {
  const result = await call("GET", "/v0/capabilities", extra);
  expect(result.status).toBe(200);
  expect(result.value.features).toEqual({ accounts: true, devices: true, signaling_mailbox: true,
    punch: enabled, relay: false, admin: false, e2ee_handshake: false, media: false });
  expect(result.value.stun_endpoints).toEqual(ordinary);
  return result.value;
}

it("仓库默认绑定保持关闭，未配置任何打洞参数也能查询能力", async () => {
  expect((env as Bindings).PUNCH_ENABLED).not.toBe("true");
  expect((await api("GET", "/v0/capabilities")).value.features.punch).toBe(false);
  await capabilities();
});

it.each([undefined, "", "false", "TRUE", "True", " true", "true ", "1", "yes"])(
  "有效端点和密钥仍须精确 opt-in，开关=%s", async value => {
    await capabilities({ ...CONFIG, PUNCH_ENABLED: value });
  });

it.each([32, 48])("显式开启且密钥为 %i 字节时声明能力", async length => {
  await capabilities({ ...CONFIG, PUNCH_ENABLED: "true", PUNCH_TICKET_SECRET: b64(new Uint8Array(length).fill(7)) }, true);
});

const invalidEndpoints: [string, string | undefined][] = [
  ["缺失", undefined], ["空字符串", ""], ["空数组", "[]"], ["损坏 JSON", "broken-json"],
  ["null", "null"], ["对象", "{}"], ["空元素", "[null]"],
  ["空 host", JSON.stringify([{ ...ENDPOINTS[0], host: "" }])],
  ["超长 host", JSON.stringify([{ ...ENDPOINTS[0], host: "a".repeat(254) }])],
  ["零端口", JSON.stringify([{ ...ENDPOINTS[0], port: 0 }])],
  ["端口超限", JSON.stringify([{ ...ENDPOINTS[0], port: 65536 }])],
  ["字符串端口", JSON.stringify([{ ...ENDPOINTS[0], port: "3478" }])],
  ["非 UDP", JSON.stringify([{ ...ENDPOINTS[0], transport: "tcp" }])],
  ["额外字段", JSON.stringify([{ ...ENDPOINTS[0], secret: "unexpected" }])],
  ["超过四项", JSON.stringify(Array(5).fill(ENDPOINTS[0]))]
];
it.each(invalidEndpoints)("开启但验票端点%s时正常返回关闭", async (_name, endpoints) => {
  await capabilities({ ...CONFIG, PUNCH_ENABLED: "true", PUNCH_UDP_ENDPOINTS: endpoints });
});

it.each([undefined, "", "invalid!", b64(new Uint8Array(31)), SECRET + "=", SECRET.slice(0, -1) + "d"])(
  "开启但密钥缺失、过短或非规范时正常返回关闭：%#", async secret => {
    await capabilities({ ...CONFIG, PUNCH_ENABLED: "true", PUNCH_TICKET_SECRET: secret });
  });

it.each([undefined, ""])("未提供环境端点（%s）时使用真实 KV 的独立验票字段", async endpoints => {
  await env.PUBLIC_CONFIG.put("public", JSON.stringify({ stun_endpoints: ORDINARY, punch_endpoints: ENDPOINTS }));
  const extra = { PUNCH_ENABLED: "true", PUNCH_UDP_ENDPOINTS: endpoints, PUNCH_TICKET_SECRET: SECRET,
    PUBLIC_CONFIG: env.PUBLIC_CONFIG };
  await capabilities(extra, true, ORDINARY);
  await capabilities({ ...extra, PUNCH_ENABLED: undefined }, false, ORDINARY);
  await capabilities({ ...extra, PUNCH_TICKET_SECRET: undefined }, false, ORDINARY);
});

it("KV 中只有普通 STUN、空或无效验票配置时不能开启", async () => {
  const extra = { PUNCH_ENABLED: "true", PUNCH_TICKET_SECRET: SECRET, PUBLIC_CONFIG: env.PUBLIC_CONFIG };
  await capabilities(extra);
  for (const punch_endpoints of [undefined, [], null, [{ ...ENDPOINTS[0], transport: "tcp" }]]) {
    await env.PUBLIC_CONFIG.put("public", JSON.stringify({ stun_endpoints: ORDINARY, punch_endpoints }));
    await capabilities(extra, false, ORDINARY);
  }
});

it("KV JSON 损坏时返回关闭，有效环境端点仍独立可用", async () => {
  await env.PUBLIC_CONFIG.put("public", "broken-json");
  const extra = { PUNCH_ENABLED: "true", PUNCH_TICKET_SECRET: SECRET, PUBLIC_CONFIG: env.PUBLIC_CONFIG };
  await capabilities(extra);
  await capabilities({ ...extra, PUNCH_UDP_ENDPOINTS: CONFIG.PUNCH_UDP_ENDPOINTS }, true);
});

it.each(["broken-json", "[]", " "])("显式无效环境端点 %s 不回退到有效 KV", async endpoints => {
  await env.PUBLIC_CONFIG.put("public", JSON.stringify({ stun_endpoints: ORDINARY, punch_endpoints: ENDPOINTS }));
  await capabilities({ ...CONFIG, PUNCH_ENABLED: "true", PUNCH_UDP_ENDPOINTS: endpoints,
    PUBLIC_CONFIG: env.PUBLIC_CONFIG }, false, ORDINARY);
});

it.each(["environment", "kv"])("能力声明与真实签票共用 %s 配置，移除密钥后立即关闭", async source => {
  const { source: initiator, target } = await pair();
  const created = await create(initiator, target);
  expect(created.status).toBe(201);
  const id = created.value.session_id;
  expect((await api("POST", `/v0/sessions/${id}/accept`, target.token,
    { expected_revision: 1 }, objectId())).status).toBe(200);
  const otherEndpoints = [{ host: "203.0.113.11", port: 3479, transport: "udp" }];
  await env.PUBLIC_CONFIG.put("public", JSON.stringify({ stun_endpoints: ORDINARY,
    punch_endpoints: source === "kv" ? ENDPOINTS : otherEndpoints }));
  const extra = { PUNCH_ENABLED: "true", PUNCH_TICKET_SECRET: SECRET,
    PUNCH_UDP_ENDPOINTS: source === "environment" ? CONFIG.PUNCH_UDP_ENDPOINTS : undefined,
    PUBLIC_CONFIG: env.PUBLIC_CONFIG };
  await capabilities(extra, true, ORDINARY);
  const path = `/v0/sessions/${id}/punch_grants`;
  const grant = await call("POST", path, extra, initiator.token, { probe_public_key: PROBE });
  expect(grant.status).toBe(200);
  expect(grant.value.udp_endpoints).toEqual(ENDPOINTS);
  expect(grant.value.relay_allowed).toBe(false);
  const [prefix, encoded, signature] = grant.value.ticket.split(".");
  expect(prefix).toBe("p1");
  const payload = new TextDecoder().decode(decode(encoded));
  const key = await crypto.subtle.importKey("raw", decode(SECRET), { name: "HMAC", hash: "SHA-256" }, false, ["verify"]);
  expect(await crypto.subtle.verify("HMAC", key, decode(signature), bytes(`onexus/punch/v1\0${payload}`))).toBe(true);
  expect(JSON.parse(payload)).toMatchObject({ sid: id, dev: initiator.id, peer: target.id, probe: PROBE, eps: ENDPOINTS });
  const missing = { ...extra, PUNCH_TICKET_SECRET: undefined };
  await capabilities(missing, false, ORDINARY);
  const unavailable = await call("POST", path, missing, initiator.token, { probe_public_key: PROBE });
  expect(unavailable.status).toBe(503);
  expect(unavailable.value.error.code).toBe("PUNCH_UNAVAILABLE");
});
