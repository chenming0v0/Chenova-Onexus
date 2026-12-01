// SPDX-License-Identifier: AGPL-3.0-only
import { b64, bytes, canonical } from "./crypto";
import { fail } from "./errors";
import type { UdpEndpoint } from "./types";

const MAX_PACKET = 576;
const TICKET_CONTEXT = "onexus/punch/v1\0";
type Claims = { v: number; sid: string; dev: string; peer: string; probe: string; exp: number };

// STUN 头 20 字节、USERNAME 头 4 字节及四字节填充、末尾 FINGERPRINT 8 字节。
export function probePacketBytes(ticket: string) {
  return 20 + 4 + Math.ceil(bytes(ticket).length / 4) * 4 + 8;
}

export async function issueTicket(secret: Uint8Array, claims: Claims, configured: UdpEndpoint[]) {
  const key = await crypto.subtle.importKey("raw", secret, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  let endpoints: UdpEndpoint[] = [], ticket = "";
  // 按配置顺序确定性选择；过长的首项不妨碍后续可容纳的端点。
  for (const endpoint of configured) {
    const selected = [...endpoints, endpoint];
    const payload = canonical({ ...claims, eps: selected });
    const mac = new Uint8Array(await crypto.subtle.sign("HMAC", key, bytes(TICKET_CONTEXT + payload)));
    const candidate = `p1.${b64(bytes(payload))}.${b64(mac)}`;
    if (probePacketBytes(candidate) <= MAX_PACKET) {
      endpoints = selected;
      ticket = candidate;
    }
  }
  if (!endpoints.length) fail(503, "PUNCH_UNAVAILABLE", "没有可在探测报文预算内使用的打洞端点。");
  return { ticket, endpoints };
}
