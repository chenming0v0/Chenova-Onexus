// SPDX-License-Identifier: AGPL-3.0-only
import { decode } from "./crypto";
import { fail, json } from "./errors";
import { issueTicket } from "./punch-ticket";
import { punchConfiguration } from "./punch-config";
import { rate } from "./rate";
import { session, writable } from "./session-store";
import { body } from "./validation";
import type { Context, PunchGrantRequest } from "./types";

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
  const { endpoints: configured, secret } = await punchConfiguration(c);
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
