// SPDX-License-Identifier: AGPL-3.0-only
import { Buffer } from "node:buffer";
import { scrypt, timingSafeEqual } from "node:crypto";
import { fail } from "./errors";
export const bytes = (v: string) => new TextEncoder().encode(v);
export const random = (length: number) => crypto.getRandomValues(new Uint8Array(length));
export const b64 = (v: Uint8Array) => Buffer.from(v).toString("base64url");
export const hex = (v: Uint8Array) => Buffer.from(v).toString("hex");
export const objectId = () => hex(random(16));
const codeAlphabet = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";
export const deviceCode = () => [...random(10)].map(b => codeAlphabet[b & 31]).join("");
export function pairingPassword() {
  const upper = "ABCDEFGHIJKLMNOPQRSTUVWXYZ", lower = "abcdefghijklmnopqrstuvwxyz", special = "!#$%&()*+,-./:;<=>?@[]^_{|}~";
  const all = upper + lower + "0123456789" + special;
  const pick = (chars: string) => chars[random(1)[0] % chars.length];
  const chars = [pick(upper), pick(lower), pick(special), ...Array.from({length:9}, () => pick(all))];
  for (let i=chars.length-1;i>0;i--) { const j=random(1)[0]%(i+1);[chars[i],chars[j]]=[chars[j],chars[i]]; }
  return chars.join("");
}
export const unhex = (v: string) => new Uint8Array(Buffer.from(v, "hex"));
export function decode(v: string, size?: number): Uint8Array {
  const result = new Uint8Array(Buffer.from(v, "base64url"));
  if (b64(result) !== v || (size !== undefined && result.length !== size)) fail(400, "INVALID_REQUEST", "二进制编码无效。");
  return result;
}
export async function sha(v: string | Uint8Array) { return hex(new Uint8Array(await crypto.subtle.digest("SHA-256", typeof v === "string" ? bytes(v) : v))); }
export const deviceId = (key: Uint8Array) => sha(new Uint8Array([...bytes("ornova/device/v0\0"), ...key]));
export async function derive(password: string, salt: string): Promise<string> {
  // 参数与共享安全报告固定一致，不以免费套餐预算降低成本。
  return new Promise((resolve, reject) => scrypt(password, decode(salt, 16), 32,
    { N: 32768, r: 8, p: 3, maxmem: 64 * 1024 * 1024 },
    (error, key) => error ? reject(error) : resolve(b64(key))));
}
export async function checkPassword(password: string, salt: string, hash: string) {
  return timingSafeEqual(decode(await derive(password, salt), 32), decode(hash, 32));
}
export async function issueToken(kind: "a1" | "d1") { const token = `${kind}_${b64(random(32))}`; return { token, hash: await sha(token) }; }
export function signingInput(instance: string, origin: string, account: string, challenge: string, nonce: string, expires: number, id: string, key: string) {
  const bstr = (s: string) => { const data = bytes(s); return [data.length >> 8, data.length & 255, ...data]; };
  const time = new Uint8Array(8); new DataView(time.buffer).setBigUint64(0, BigInt(expires));
  return b64(new Uint8Array([...bytes("ornova/register/v0\0"), ...unhex(instance), ...bstr(origin), ...bstr(account),
    ...unhex(challenge), ...decode(nonce, 32), ...time, ...unhex(id), ...decode(key, 32)]));
}
export async function proofValid(key: string, proof: string, input: string) {
  try {
    const publicKey = await crypto.subtle.importKey("raw", decode(key, 32), "Ed25519", false, ["verify"]);
    return await crypto.subtle.verify("Ed25519", publicKey, decode(proof, 64), decode(input));
  } catch { return false; }
}
export function canonical(value: unknown): string {
  if (Array.isArray(value)) return `[${value.map(canonical).join(",")}]`;
  if (value !== null && typeof value === "object") return `{${Object.entries(value).sort(([a], [b]) => a.localeCompare(b)).map(([k,v]) => `${JSON.stringify(k)}:${canonical(v)}`).join(",")}}`;
  return JSON.stringify(value);
}
