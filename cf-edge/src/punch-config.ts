// SPDX-License-Identifier: AGPL-3.0-only
import { decode } from "./crypto";
import { fail } from "./errors";
import { valid, resolve } from "./validation";
import type { Context, UdpEndpoint } from "./types";

// 能力声明与签票入口共用解析；开关只控制客户端是否发现完整打洞能力。
export async function punchConfiguration(c: Context) {
  const endpoints = await punchEndpoints(c);
  const secret = punchSecret(c);
  return { endpoints, secret };
}

export async function punchEnabled(c: Context): Promise<boolean> {
  if (c.env.PUNCH_ENABLED !== "true") return false;
  try {
    const { endpoints } = await punchConfiguration(c);
    return endpoints.length > 0;
  } catch {
    // 配置错误只关闭打洞声明，其他控制面能力仍可正常查询。
    return false;
  }
}

async function punchEndpoints(c: Context): Promise<UdpEndpoint[]> {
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
