// SPDX-License-Identifier: AGPL-3.0-or-later
// 信令端点实现，契约见 api/openapi.yaml

import type {
  AddressRequest,
  Candidate,
  CandidatesRequest,
  Env,
  RegisterRequest,
  RegisterResponse,
  SessionRequest,
  SessionResponse,
  TicketContext,
} from "./types";
import { requireTicket, signTicket, verifyDeviceId } from "./auth";
import { err, json } from "./errors";
import { checkRate } from "./ratelimit";

const ONLINE_WINDOW_SEC = 90;
const CANDIDATE_WINDOW_SEC = 60;
const SESSION_TTL_SEC = 60;
const DEVICE_ID_PATTERN = /^[0-9a-f]{32}$/;

function now(): number {
  return Math.floor(Date.now() / 1000);
}

async function readJson<T>(req: Request): Promise<T | null> {
  try {
    return (await req.json()) as T;
  } catch {
    return null;
  }
}

function isCandidate(value: unknown): value is Candidate {
  if (typeof value !== "object" || value === null) return false;
  const record = value as Record<string, unknown>;
  return (
    (record.type === "srflx" || record.type === "local") &&
    typeof record.ip === "string" &&
    record.ip.length > 0 &&
    record.ip.length <= 64 &&
    typeof record.port === "number" &&
    record.port >= 0 &&
    record.port <= 65535
  );
}

export async function handleRegister(req: Request, env: Env): Promise<Response> {
  const body = await readJson<RegisterRequest>(req);
  if (!body) return err(400, "INVALID_REQUEST", "请求体不是合法 JSON");
  if (typeof body.device_id !== "string" || !DEVICE_ID_PATTERN.test(body.device_id)) {
    return err(400, "INVALID_REQUEST", "device_id 必须是 32 位小写 hex");
  }
  if (typeof body.ed25519_pub !== "string" || !(await verifyDeviceId(body.device_id, body.ed25519_pub))) {
    return err(400, "INVALID_REQUEST", "ed25519_pub 与 device_id 不匹配");
  }
  if (typeof body.udp_port !== "number" || body.udp_port < 1 || body.udp_port > 65535) {
    return err(400, "INVALID_REQUEST", "udp_port 非法");
  }
  const limited = checkRate(`register:${body.device_id}`, 6);
  if (!limited.allowed) return err(429, "RATE_LIMITED", "注册过于频繁", limited.retryAfter);

  const blocked = await env.DB.prepare("SELECT device_id FROM blacklist WHERE device_id = ?")
    .bind(body.device_id)
    .first();
  if (blocked) return err(403, "FORBIDDEN", "设备已被封禁");

  const observedIp = req.headers.get("CF-Connecting-IP") ?? "unknown";
  const ts = now();
  await env.DB.prepare(
    `INSERT INTO devices (device_id, ed25519_pub, name, udp_port, observed_ip, last_seen_at, created_at)
     VALUES (?, ?, ?, ?, ?, ?, ?)
     ON CONFLICT(device_id) DO UPDATE SET
       ed25519_pub = excluded.ed25519_pub,
       name = excluded.name,
       udp_port = excluded.udp_port,
       observed_ip = excluded.observed_ip,
       last_seen_at = excluded.last_seen_at`,
  )
    .bind(body.device_id, body.ed25519_pub, body.name ?? null, body.udp_port, observedIp, ts, ts)
    .run();

  const ticket = await signTicket(env, body.device_id);
  const response: RegisterResponse = {
    ticket,
    expires_in: 300,
    observed_addr: observedIp,
    server_time: new Date().toISOString(),
  };
  return json(response);
}

export function handleAddress(req: Request, env: Env): Promise<Response> {
  return requireTicket(req, env, async (innerReq, innerEnv, innerCtx) => {
    const limited = checkRate(`address:${innerCtx.deviceId}`, 30);
    if (!limited.allowed) return err(429, "RATE_LIMITED", "查询过于频繁", limited.retryAfter);
    const body = await readJson<AddressRequest>(innerReq);
    if (!body || typeof body.target_device_id !== "string" || !DEVICE_ID_PATTERN.test(body.target_device_id)) {
      return err(400, "INVALID_REQUEST", "target_device_id 非法");
    }
    const peer = await innerEnv.DB.prepare(
      "SELECT device_id, ed25519_pub, name, last_seen_at FROM devices WHERE device_id = ?",
    )
      .bind(body.target_device_id)
      .first<{ device_id: string; ed25519_pub: string; name: string | null; last_seen_at: number }>();
    if (!peer) {
      return json({
        target: {
          device_id: body.target_device_id,
          ed25519_pub: "",
          online: false,
          candidates: [],
        },
      });
    }
    const candidates = await innerEnv.DB.prepare(
      `SELECT type, ip, port FROM candidates
       WHERE device_id = ? AND submitted_at > ?
       ORDER BY submitted_at DESC LIMIT 16`,
    )
      .bind(body.target_device_id, now() - CANDIDATE_WINDOW_SEC)
      .all<Candidate>();
    await innerEnv.DB.prepare("UPDATE devices SET last_seen_at = ? WHERE device_id = ?")
      .bind(now(), innerCtx.deviceId)
      .run();
    return json({
      target: {
        device_id: peer.device_id,
        ed25519_pub: peer.ed25519_pub,
        name: peer.name ?? undefined,
        online: now() - peer.last_seen_at < ONLINE_WINDOW_SEC,
        candidates: candidates.results ?? [],
      },
    });
  });
}

export function handleCandidates(req: Request, env: Env): Promise<Response> {
  return requireTicket(req, env, async (innerReq, innerEnv, ctx) => {
    const limited = checkRate(`candidates:${ctx.deviceId}`, 60);
    if (!limited.allowed) return err(429, "RATE_LIMITED", "提交过于频繁", limited.retryAfter);
    const body = await readJson<CandidatesRequest>(innerReq);
    if (!body || !Array.isArray(body.candidates) || body.candidates.length > 16) {
      return err(400, "INVALID_REQUEST", "candidates 非法");
    }
    for (const candidate of body.candidates) {
      if (!isCandidate(candidate)) return err(400, "INVALID_REQUEST", "候选格式非法");
    }
    const ts = now();
    for (const candidate of body.candidates) {
      await innerEnv.DB.prepare(
        "INSERT INTO candidates (device_id, type, ip, port, submitted_at) VALUES (?, ?, ?, ?, ?)",
      )
        .bind(ctx.deviceId, candidate.type, candidate.ip, candidate.port, ts)
        .run();
    }
    await innerEnv.DB.prepare("UPDATE devices SET last_seen_at = ? WHERE device_id = ?")
      .bind(ts, ctx.deviceId)
      .run();
    await innerEnv.DB.prepare("DELETE FROM candidates WHERE submitted_at <= ?")
      .bind(ts - CANDIDATE_WINDOW_SEC * 2)
      .run();

    const peerRow = await innerEnv.DB.prepare(
      `SELECT CASE WHEN host_id = ? THEN client_id ELSE host_id END AS peer_id
       FROM sessions
       WHERE (host_id = ? OR client_id = ?) AND expires_at > ?
       ORDER BY created_at DESC LIMIT 1`,
    )
      .bind(ctx.deviceId, ctx.deviceId, ctx.deviceId, ts)
      .first<{ peer_id: string }>();
    if (!peerRow) return json({ peer_candidates: [] });
    const peerCandidates = await innerEnv.DB.prepare(
      `SELECT type, ip, port FROM candidates
       WHERE device_id = ? AND submitted_at > ?
       ORDER BY submitted_at DESC LIMIT 16`,
    )
      .bind(peerRow.peer_id, ts - CANDIDATE_WINDOW_SEC)
      .all<Candidate>();
    return json({ peer_candidates: peerCandidates.results ?? [] });
  });
}

export function handleSession(req: Request, env: Env): Promise<Response> {
  return requireTicket(req, env, async (innerReq, innerEnv, ctx) => {
    const limited = checkRate(`session:${ctx.deviceId}`, 12);
    if (!limited.allowed) return err(429, "RATE_LIMITED", "会话登记过于频繁", limited.retryAfter);
    const body = await readJson<SessionRequest>(innerReq);
    if (
      !body ||
      typeof body.target_device_id !== "string" ||
      !DEVICE_ID_PATTERN.test(body.target_device_id) ||
      !Array.isArray(body.local_candidates)
    ) {
      return err(400, "INVALID_REQUEST", "会话请求非法");
    }
    const target = await innerEnv.DB.prepare("SELECT device_id FROM devices WHERE device_id = ?")
      .bind(body.target_device_id)
      .first();
    if (!target) return err(404, "NOT_FOUND", "目标设备未注册");
    const ts = now();
    const sessionId = crypto.randomUUID();
    await innerEnv.DB.prepare(
      "INSERT INTO sessions (session_id, host_id, client_id, created_at, expires_at) VALUES (?, ?, ?, ?, ?)",
    )
      .bind(sessionId, ctx.deviceId, body.target_device_id, ts, ts + SESSION_TTL_SEC)
      .run();
    for (const candidate of body.local_candidates) {
      if (!isCandidate(candidate)) continue;
      await innerEnv.DB.prepare(
        "INSERT INTO candidates (device_id, type, ip, port, submitted_at) VALUES (?, ?, ?, ?, ?)",
      )
        .bind(ctx.deviceId, candidate.type, candidate.ip, candidate.port, ts)
        .run();
    }
    await innerEnv.DB.prepare("DELETE FROM sessions WHERE expires_at < ?")
      .bind(ts)
      .run();
    const response: SessionResponse = { session_id: sessionId, expires_in: SESSION_TTL_SEC };
    return json(response);
  });
}
