// SPDX-License-Identifier: AGPL-3.0-or-later
// 票据签发/校验（HMAC-SHA256 自包含）与设备 ID 校验工具

import type { Env, TicketContext } from "./types";
import { err } from "./errors";

const encoder = new TextEncoder();
const decoder = new TextDecoder();

export function bytesToHex(bytes: Uint8Array): string {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

export function base64UrlEncode(data: Uint8Array): string {
  let binary = "";
  for (const byte of data) binary += String.fromCharCode(byte);
  return btoa(binary).replaceAll("+", "-").replaceAll("/", "_").replaceAll("=", "");
}

export function base64UrlDecode(text: string): Uint8Array {
  const padded = text.replaceAll("-", "+").replaceAll("_", "/");
  const binary = atob(padded + "=".repeat((4 - (padded.length % 4)) % 4));
  return Uint8Array.from(binary, (ch) => ch.charCodeAt(0));
}

/** 校验 ed25519_pub 的 SHA-256 前 16 字节是否等于 device_id */
export async function verifyDeviceId(deviceId: string, publicKeyBase64: string): Promise<boolean> {
  let pub: Uint8Array;
  try {
    pub = Uint8Array.from(atob(publicKeyBase64), (ch) => ch.charCodeAt(0));
  } catch {
    return false;
  }
  if (pub.length !== 32) return false;
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", pub));
  return bytesToHex(digest.slice(0, 16)) === deviceId;
}

async function hmacKey(secret: string): Promise<CryptoKey> {
  return crypto.subtle.importKey(
    "raw",
    encoder.encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
}

interface TicketPayload {
  did: string;
  exp: number;
}

export async function signTicket(env: Env, deviceId: string, ttlSeconds = 300): Promise<string> {
  const payload: TicketPayload = { did: deviceId, exp: Math.floor(Date.now() / 1000) + ttlSeconds };
  const payloadPart = base64UrlEncode(encoder.encode(JSON.stringify(payload)));
  const key = await hmacKey(env.TICKET_SECRET);
  const signature = new Uint8Array(
    await crypto.subtle.sign("HMAC", key, encoder.encode(payloadPart)),
  );
  return `${payloadPart}.${base64UrlEncode(signature)}`;
}

export async function verifyTicket(env: Env, ticket: string): Promise<TicketPayload | null> {
  const [payloadPart, signaturePart] = ticket.split(".");
  if (!payloadPart || !signaturePart) return null;
  const key = await hmacKey(env.TICKET_SECRET);
  const expected = new Uint8Array(
    await crypto.subtle.sign("HMAC", key, encoder.encode(payloadPart)),
  );
  let actual: Uint8Array;
  try {
    actual = base64UrlDecode(signaturePart);
  } catch {
    return null;
  }
  if (actual.length !== expected.length) return null;
  let diff = 0;
  for (let i = 0; i < expected.length; i += 1) diff |= expected[i]! ^ actual[i]!;
  if (diff !== 0) return null;
  try {
    const payload = JSON.parse(decoder.decode(base64UrlDecode(payloadPart))) as TicketPayload;
    if (typeof payload.did !== "string" || typeof payload.exp !== "number") return null;
    if (payload.exp < Math.floor(Date.now() / 1000)) return null;
    if (await env.KV.get(`revoked:${payload.did}`)) return null;
    return payload;
  } catch {
    return null;
  }
}

/** 票据中间件：解析 Authorization: Bearer <ticket> */
export async function requireTicket(
  req: Request,
  env: Env,
  handler: (req: Request, env: Env, ctx: TicketContext) => Promise<Response>,
): Promise<Response> {
  const header = req.headers.get("authorization") ?? "";
  const ticket = header.startsWith("Bearer ") ? header.slice(7) : "";
  if (!ticket) return err(401, "UNAUTHORIZED", "缺少票据");
  const payload = await verifyTicket(env, ticket);
  if (!payload) return err(401, "UNAUTHORIZED", "票据无效或已过期");
  return handler(req, env, { deviceId: payload.did });
}

/** 账号会话令牌：与票据同构，载荷字段为 aid */
export async function signSessionToken(env: Env, accountId: string, ttlSeconds = 604800): Promise<string> {
  const payload = { aid: accountId, exp: Math.floor(Date.now() / 1000) + ttlSeconds };
  const payloadPart = base64UrlEncode(encoder.encode(JSON.stringify(payload)));
  const key = await hmacKey(env.TICKET_SECRET);
  const signature = new Uint8Array(
    await crypto.subtle.sign("HMAC", key, encoder.encode(`session:${payloadPart}`)),
  );
  return `${payloadPart}.${base64UrlEncode(signature)}`;
}

export async function verifySessionToken(env: Env, token: string): Promise<string | null> {
  const [payloadPart, signaturePart] = token.split(".");
  if (!payloadPart || !signaturePart) return null;
  const key = await hmacKey(env.TICKET_SECRET);
  const expected = new Uint8Array(
    await crypto.subtle.sign("HMAC", key, encoder.encode(`session:${payloadPart}`)),
  );
  let actual: Uint8Array;
  try {
    actual = base64UrlDecode(signaturePart);
  } catch {
    return null;
  }
  if (actual.length !== expected.length) return null;
  let diff = 0;
  for (let i = 0; i < expected.length; i += 1) diff |= expected[i]! ^ actual[i]!;
  if (diff !== 0) return null;
  try {
    const payload = JSON.parse(decoder.decode(base64UrlDecode(payloadPart))) as {
      aid: string;
      exp: number;
    };
    if (payload.exp < Math.floor(Date.now() / 1000)) return null;
    return payload.aid;
  } catch {
    return null;
  }
}
