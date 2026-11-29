// SPDX-License-Identifier: AGPL-3.0-or-later
// 账号端点：注册/登录/设备绑定

import type { AccountLoginRequest, AccountRegisterRequest, BindDeviceRequest, Env } from "./types";
import { signSessionToken, verifySessionToken } from "./auth";
import { err, json } from "./errors";
import { checkRate } from "./ratelimit";

const PBKDF2_ITERATIONS = 100_000;
const encoder = new TextEncoder();

function bytesToBase64(bytes: Uint8Array): string {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary);
}

function base64ToBytes(text: string): Uint8Array {
  return Uint8Array.from(atob(text), (ch) => ch.charCodeAt(0));
}

async function derivePasswordHash(password: string, salt: Uint8Array): Promise<Uint8Array> {
  const keyMaterial = await crypto.subtle.importKey("raw", encoder.encode(password), "PBKDF2", false, [
    "deriveBits",
  ]);
  const bits = await crypto.subtle.deriveBits(
    { name: "PBKDF2", hash: "SHA-256", salt, iterations: PBKDF2_ITERATIONS },
    keyMaterial,
    256,
  );
  return new Uint8Array(bits);
}

async function hashPassword(password: string): Promise<string> {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const hash = await derivePasswordHash(password, salt);
  return `pbkdf2$${PBKDF2_ITERATIONS}$${bytesToBase64(salt)}$${bytesToBase64(hash)}`;
}

async function verifyPassword(password: string, stored: string): Promise<boolean> {
  const parts = stored.split("$");
  if (parts.length !== 4 || parts[0] !== "pbkdf2") return false;
  const iterations = Number(parts[1]);
  if (!Number.isFinite(iterations) || iterations < 1000) return false;
  const salt = base64ToBytes(parts[2]!);
  const expected = base64ToBytes(parts[3]!);
  const keyMaterial = await crypto.subtle.importKey("raw", encoder.encode(password), "PBKDF2", false, [
    "deriveBits",
  ]);
  const bits = new Uint8Array(
    await crypto.subtle.deriveBits(
      { name: "PBKDF2", hash: "SHA-256", salt, iterations },
      keyMaterial,
      256,
    ),
  );
  if (bits.length !== expected.length) return false;
  let diff = 0;
  for (let i = 0; i < bits.length; i += 1) diff |= bits[i]! ^ expected[i]!;
  return diff === 0;
}

async function readJson<T>(req: Request): Promise<T | null> {
  try {
    return (await req.json()) as T;
  } catch {
    return null;
  }
}

export async function handleAccountRegister(req: Request, env: Env): Promise<Response> {
  const limited = checkRate(`account-register:${req.headers.get("CF-Connecting-IP") ?? "unknown"}`, 10);
  if (!limited.allowed) return err(429, "RATE_LIMITED", "注册过于频繁", limited.retryAfter);
  const body = await readJson<AccountRegisterRequest>(req);
  if (!body) return err(400, "INVALID_REQUEST", "请求体不是合法 JSON");
  if (typeof body.username !== "string" || !/^[A-Za-z0-9_-]{3,32}$/.test(body.username)) {
    return err(400, "INVALID_REQUEST", "用户名需为 3-32 位字母数字下划线");
  }
  if (typeof body.password !== "string" || body.password.length < 8 || body.password.length > 128) {
    return err(400, "INVALID_REQUEST", "密码长度需为 8-128");
  }
  const existing = await env.DB.prepare("SELECT account_id FROM accounts WHERE username = ?")
    .bind(body.username)
    .first();
  if (existing) return err(409, "USERNAME_TAKEN", "用户名已存在");
  const accountId = crypto.randomUUID();
  const pwHash = await hashPassword(body.password);
  await env.DB.prepare("INSERT INTO accounts (account_id, username, pw_hash, created_at) VALUES (?, ?, ?, ?)")
    .bind(accountId, body.username, pwHash, Math.floor(Date.now() / 1000))
    .run();
  return json({ account_id: accountId }, 201);
}

export async function handleAccountLogin(req: Request, env: Env): Promise<Response> {
  const limited = checkRate(`account-login:${req.headers.get("CF-Connecting-IP") ?? "unknown"}`, 20);
  if (!limited.allowed) return err(429, "RATE_LIMITED", "登录尝试过于频繁", limited.retryAfter);
  const body = await readJson<AccountLoginRequest>(req);
  if (!body || typeof body.username !== "string" || typeof body.password !== "string") {
    return err(400, "INVALID_REQUEST", "请求体非法");
  }
  const account = await env.DB.prepare(
    "SELECT account_id, pw_hash FROM accounts WHERE username = ?",
  )
    .bind(body.username)
    .first<{ account_id: string; pw_hash: string }>();
  if (!account || !(await verifyPassword(body.password, account.pw_hash))) {
    return err(401, "UNAUTHORIZED", "用户名或密码错误");
  }
  const sessionToken = await signSessionToken(env, account.account_id);
  return json({
    account_id: account.account_id,
    session_token: sessionToken,
    expires_in: 604800,
  });
}

export async function handleAccountBindDevice(req: Request, env: Env): Promise<Response> {
  const header = req.headers.get("authorization") ?? "";
  const token = header.startsWith("Bearer ") ? header.slice(7) : "";
  if (!token) return err(401, "UNAUTHORIZED", "缺少会话令牌");
  const accountId = await verifySessionToken(env, token);
  if (!accountId) return err(401, "UNAUTHORIZED", "会话令牌无效或已过期");
  const body = await readJson<BindDeviceRequest>(req);
  if (!body || typeof body.device_id !== "string" || !/^[0-9a-f]{32}$/.test(body.device_id)) {
    return err(400, "INVALID_REQUEST", "device_id 非法");
  }
  const bound = await env.DB.prepare(
    "SELECT account_id FROM account_devices WHERE device_id = ? AND account_id != ?",
  )
    .bind(body.device_id, accountId)
    .first();
  if (bound) return err(409, "DEVICE_ALREADY_BOUND", "设备已绑定其他账号");
  await env.DB.prepare(
    "INSERT OR IGNORE INTO account_devices (account_id, device_id, bound_at) VALUES (?, ?, ?)",
  )
    .bind(accountId, body.device_id, Math.floor(Date.now() / 1000))
    .run();
  return new Response(null, { status: 204 });
}
