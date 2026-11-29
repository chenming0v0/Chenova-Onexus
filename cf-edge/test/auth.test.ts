// SPDX-License-Identifier: AGPL-3.0-or-later

import { describe, expect, it } from "vitest";
import { signTicket, verifyTicket, verifyDeviceId } from "../src/auth";
import type { Env } from "../src/types";

function fakeEnv(): Env {
  return {
    DB: {} as Env["DB"],
    KV: { get: async () => null } as unknown as Env["KV"],
    TICKET_SECRET: "test-secret-0123456789abcdef0123456789abcdef",
    ENV: "test",
  };
}

describe("票据签发与校验", () => {
  it("签名后可校验通过", async () => {
    const env = fakeEnv();
    const ticket = await signTicket(env, "0123456789abcdef0123456789abcdef");
    const payload = await verifyTicket(env, ticket);
    expect(payload?.did).toBe("0123456789abcdef0123456789abcdef");
  });

  it("篡改载荷后校验失败", async () => {
    const env = fakeEnv();
    const ticket = await signTicket(env, "0123456789abcdef0123456789abcdef");
    const [payload, signature] = ticket.split(".");
    const tampered = `${payload}x.${signature}`;
    expect(await verifyTicket(env, tampered)).toBeNull();
  });
});

describe("设备 ID 校验", () => {
  it("公钥 SHA-256 前 16 字节与 device_id 一致时通过", async () => {
    const pub = new Uint8Array(32).fill(7);
    const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", pub));
    const deviceId = Array.from(digest.slice(0, 16), (b) => b.toString(16).padStart(2, "0")).join("");
    const pubBase64 = btoa(String.fromCharCode(...pub));
    expect(await verifyDeviceId(deviceId, pubBase64)).toBe(true);
  });

  it("不匹配时失败", async () => {
    expect(await verifyDeviceId("0".repeat(32), btoa(String.fromCharCode(...new Uint8Array(32))))).toBe(false);
  });
});
