// SPDX-License-Identifier: AGPL-3.0-only
import { decode } from "./crypto";
import { fail, json } from "./errors";
import { issueTicket } from "./punch-ticket";
import { rate } from "./rate";
import { session, writable } from "./session-store";
import { body, valid, resolve } from "./validation";
import type { Context, PunchGrantRequest, UdpEndpoint } from "./types";

export const PUNCH_TICKET_SECONDS = 30;

// CF 只签票，不承载任何 UDP；票据由自建打洞服务用同一密钥离线验证。
export async function issuePunchGrant(c: Context, id: string) {
  const input = await body<PunchGrantRequest>(c.request, "PunchGrantRequest");
  decode(input.probe_public_key, 32);
  await rate(c, `punch:${c.principal!.device_id}`, 6, 60);
  const current = await session(c, id);
  writable(c, current);
  if (current.state !== "accepted") fail(409, "STATE_CONFLICT");
  const now = c.now;
  if (current.admission_expires_at === null || current.admission_expires_at <= now)
    fail(410, "SESSION_EXPIRED");
  const configured = await punchEndpoints(c);
  const secret = punchSecret(c);
  const self = c.principal!.device_id!;
  const peer = current.initiator_id === self ? current.target_id : current.initiator_id;
  // 同一时间窗口及相同配置得到相同票据；媒体续租不能延长原准入期限。
  const expires = Math.min(
    Math.floor(now / PUNCH_TICKET_SECONDS) * PUNCH_TICKET_SECONDS + PUNCH_TICKET_SECONDS,
    current.expires_at, current.admission_expires_at);
  const { ticket, endpoints } = await issueTicket(secret,
    { v: 1, sid: id, dev: self, peer, probe: input.probe_public_key, exp: expires }, configured);
  return json({ session_id: id, device_id: self, ticket, expires_at: expires, udp_endpoints: endpoints, relay_allowed: false });
}

export async function punchEndpoints(c: Context): Promise<UdpEndpoint[]> {
  const raw = c.env.PUNCH_UDP_ENDPOINTS;
  if (raw !== undefined && raw !== "") {
    let parsed: unknown;
    try { parsed = JSON.parse(raw); } catch { fail(503, "PUNCH_UNAVAILABLE", "打洞服务端点配置无效。"); }
    if (!isEndpoints(parsed)) fail(503, "PUNCH_UNAVAILABLE", "打洞服务端点配置无效。");
    return parsed;
  }
  if (c.env.PUBLIC_CONFIG) {
    // 验票端点有独立公开字段，不把普通 STUN 服务当作共享密钥验票服务。
    try {
      const config = await c.env.PUBLIC_CONFIG.get<{ punch_endpoints?: unknown }>("public", "json");
      const endpoints = config?.punch_endpoints;
      if (isEndpoints(endpoints)) return endpoints;
    } catch { return []; }
  }
  return [];
}

function punchSecret(c: Context): Uint8Array {
  let key: Uint8Array;
  try { key = decode(c.env.PUNCH_TICKET_SECRET ?? ""); }
  catch { return fail(503, "PUNCH_UNAVAILABLE", "打洞票据密钥未配置或格式无效。"); }
  if (key.length < 32) fail(503, "PUNCH_UNAVAILABLE", "打洞票据密钥必须至少 32 字节。");
  return key;
}

function isEndpoints(value: unknown): value is UdpEndpoint[] {
  return Array.isArray(value) && value.length >= 1 && value.length <= 4
    && value.every(endpoint => valid(resolve("#/components/schemas/UdpEndpoint"), endpoint));
}
