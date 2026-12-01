// SPDX-License-Identifier: AGPL-3.0-only
import { b64, bytes, canonical, decode } from "./crypto";
import { fail, json } from "./errors";
import { rate } from "./rate";
import { session, writable } from "./session-store";
import { body } from "./validation";
import type { Context, PunchGrantRequest, UdpEndpoint } from "./types";

export const PUNCH_TICKET_SECONDS = 30;
const TICKET_CONTEXT = "onexus/punch/v1\0";

// CF 只签票，不承载任何 UDP；票据由自建打洞服务用同一密钥离线验证。
export async function issuePunchGrant(c: Context, id: string) {
  const input = await body<PunchGrantRequest>(c.request, "PunchGrantRequest");
  await rate(c, `punch:${c.principal!.device_id}`, 6, 60);
  const current = await session(c, id);
  writable(c, current);
  if (current.state !== "accepted") fail(409, "STATE_CONFLICT");
  const endpoints = await punchEndpoints(c);
  const secret = punchSecret(c);
  const self = c.principal!.device_id!;
  const peer = current.initiator_id === self ? current.target_id : current.initiator_id;
  // 固定 30 秒窗口使同窗口重试产生逐字节相同的票据，无需额外幂等表。
  const expires = Math.min(
    Math.floor(c.now / PUNCH_TICKET_SECONDS) * PUNCH_TICKET_SECONDS + PUNCH_TICKET_SECONDS,
    current.expires_at,
    current.admission_expires_at ?? current.expires_at);
  if (expires <= c.now) fail(410, "SESSION_EXPIRED");
  const payload = canonical({ v: 1, sid: id, dev: self, peer, probe: input.probe_public_key, exp: expires, eps: endpoints });
  const ticket = `p1.${b64(bytes(payload))}.${b64(await sign(secret, payload))}`;
  return json({ session_id: id, device_id: self, ticket, expires_at: expires, udp_endpoints: endpoints, relay_allowed: false });
}

export async function punchEndpoints(c: Context): Promise<UdpEndpoint[]> {
  const raw = c.env.PUNCH_UDP_ENDPOINTS;
  if (raw !== undefined && raw !== "") {
    let parsed: unknown;
    try { parsed = JSON.parse(raw); } catch { fail(503, "PUNCH_UNAVAILABLE", "打洞服务端点配置无效。"); }
    if (!Array.isArray(parsed) || parsed.length < 1 || parsed.length > 4 || !parsed.every(isUdpEndpoint))
      fail(503, "PUNCH_UNAVAILABLE", "打洞服务端点配置无效。");
    return parsed as UdpEndpoint[];
  }
  if (c.env.PUBLIC_CONFIG) {
    // 公开配置可陈旧，只影响发现的 UDP 服务，不影响鉴权与撤销。
    try {
      const config = await c.env.PUBLIC_CONFIG.get<{ stun_endpoints?: unknown[] }>("public", "json");
      if (Array.isArray(config?.stun_endpoints) && config.stun_endpoints.length >= 1
        && config.stun_endpoints.length <= 4 && config.stun_endpoints.every(isUdpEndpoint))
        return config.stun_endpoints as UdpEndpoint[];
    } catch { return []; }
  }
  return [];
}

export function punchConfigured(c: Context) { return Boolean(c.env.PUNCH_TICKET_SECRET); }

function punchSecret(c: Context): Uint8Array {
  let key: Uint8Array;
  try { key = decode(c.env.PUNCH_TICKET_SECRET ?? ""); }
  catch { return fail(503, "PUNCH_UNAVAILABLE", "打洞票据密钥未配置。"); }
  if (key.length < 32) fail(503, "PUNCH_UNAVAILABLE", "打洞票据密钥未配置。");
  return key;
}

async function sign(secret: Uint8Array, payload: string) {
  const key = await crypto.subtle.importKey("raw", secret, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return new Uint8Array(await crypto.subtle.sign("HMAC", key, bytes(TICKET_CONTEXT + payload)));
}

function isUdpEndpoint(value: unknown): boolean {
  if (!value || typeof value !== "object") return false;
  const v = value as Record<string, unknown>;
  return Object.keys(v).length === 3 && typeof v.host === "string" && v.host.length >= 1 && v.host.length <= 253
    && typeof v.port === "number" && Number.isInteger(v.port) && v.port >= 1 && v.port <= 65535
    && v.transport === "udp";
}
