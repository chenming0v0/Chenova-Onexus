// SPDX-License-Identifier: AGPL-3.0-only
import { isIP } from "node:net";
import contract from "./contract.json";
import { fail } from "./errors";
// 只解释本契约使用的 JSON Schema 子集，避免在 Worker 中动态生成校验代码。
type Schema = { $ref?: string; type?: string; const?: unknown; enum?: unknown[]; oneOf?: Schema[]; anyOf?: Schema[]; not?: Schema; properties?: Record<string, Schema>; required?: string[]; additionalProperties?: boolean; items?: Schema; maxItems?: number; minItems?: number; minLength?: number; maxLength?: number; pattern?: string; format?: string; minimum?: number; maximum?: number };
export function resolve(ref: string): Schema {
  return ref.slice(2).split("/").reduce((v: any, k) => v[k], contract);
}
export function valid(s: Schema, v: unknown): boolean {
  if (s.$ref) return valid(resolve(s.$ref), v);
  if (s.oneOf && s.oneOf.filter(x => valid(x, v)).length !== 1) return false;
  if (s.not && valid(s.not, v)) return false;
  if (s.anyOf && !s.anyOf.some(x => valid(x, v))) return false;
  if (s.required && (!v || typeof v !== "object" || !s.required.every(k => Object.hasOwn(v, k)))) return false;
  if (s.const !== undefined && s.const !== v) return false;
  if (s.enum && !s.enum.includes(v)) return false;
  if (s.type === "object") {
    if (!v || typeof v !== "object" || Array.isArray(v)) return false;
    const o = v as Record<string, unknown>, props = s.properties || {};
    return (s.required || []).every(k => Object.hasOwn(o, k)) && Object.entries(o).every(([k,x]) =>
      Object.hasOwn(props, k) ? valid(props[k], x) : s.additionalProperties !== false);
  }
  if (s.type === "array") return Array.isArray(v) && v.length <= (s.maxItems ?? Infinity) && v.length >= (s.minItems ?? 0) && v.every(x => valid(s.items!, x));
  if (s.type === "boolean") return typeof v === "boolean";
  if (s.type === "integer") return typeof v === "number" && Number.isSafeInteger(v) && v >= (s.minimum ?? -Infinity) && v <= (s.maximum ?? Infinity);
  if (s.type === "string") {
    if (typeof v !== "string") return false;
    const n = [...v].length;
    if (n < (s.minLength ?? 0) || n > (s.maxLength ?? Infinity) || (s.pattern && !new RegExp(s.pattern).test(v))) return false;
    if (s.format === "ipv4" || s.format === "ipv6") return !v.includes("%") && isIP(v) === (s.format === "ipv4" ? 4 : 6);
    if (s.format === "uri") { try { new URL(v); } catch { return false; } }
  }
  return true;
}
export function validate(name: string, v: unknown, invalidStatus: 400 | 404 = 400) {
  if (valid(resolve(`#/components/schemas/${name}`), v)) return;
  if (invalidStatus === 404) fail(404, "NOT_FOUND");
  fail(400, "INVALID_REQUEST", "请求字段不符合接口契约。");
}
// JSON.parse 不报告重复键；在解析前扫描嵌套对象和转义键。
export function parseJson(text: string): unknown {
  let i = 0;
  const ws = () => { while (/\s/.test(text[i] ?? "") && i < text.length) i++; };
  const str = () => { const start = i++; while (i < text.length) { const ch = text[i++]; if (ch === "\\") i++; else if (ch === '"') return JSON.parse(text.slice(start, i)) as string; } throw Error(); };
  const value = (depth: number): void => {
    if (depth > 32) throw Error(); ws();
    if (text[i] === '"') { str(); return; }
    if (text[i] === "{" || text[i] === "[") {
      const obj = text[i++] === "{", end = obj ? "}" : "]", keys = new Set<string>(); ws();
      if (text[i] === end) { i++; return; }
      while (i < text.length) {
        if (obj) { ws(); if (text[i] !== '"') throw Error(); const key = str(); if (keys.has(key)) throw Error(); keys.add(key); ws(); if (text[i++] !== ":") throw Error(); }
        value(depth + 1); ws(); if (text[i] === end) { i++; return; } if (text[i++] !== ",") throw Error();
      }
      throw Error();
    }
    const start = i; while (i < text.length && !/[\s,\]}]/.test(text[i])) i++; if (i === start) throw Error();
  };
  try { value(0); ws(); if (i !== text.length) throw Error(); return JSON.parse(text); }
  catch { return fail(400, "INVALID_REQUEST", "JSON 无效或存在重复键。"); }
}
export async function body<T>(request: Request, schema: string, invalidStatus: 400 | 404 = 400): Promise<T> {
  const media = request.headers.get("content-type") || "";
  if (!/^application\/json(?:\s*;\s*charset=utf-8)?$/i.test(media) || ![null,"identity"].includes(request.headers.get("content-encoding"))) fail(415, "UNSUPPORTED_MEDIA_TYPE");
  const reader = request.body?.getReader(); const parts: Uint8Array[] = []; let length = 0;
  if (reader) while (true) {
    const next = await reader.read(); if (next.done) break;
    length += next.value.length;
    if (length > 16384) { await reader.cancel(); fail(413, "PAYLOAD_TOO_LARGE"); } parts.push(next.value);
  }
  const data = new Uint8Array(length); let offset = 0;
  for (const part of parts) { data.set(part, offset); offset += part.length; }
  let text: string;
  try { text = new TextDecoder("utf-8", { fatal: true, ignoreBOM: false }).decode(data); } catch { return fail(400,"INVALID_REQUEST"); }
  const result = parseJson(text);
  if (schema === "SessionCreateRequest" && result && typeof result === "object" && "wire_version" in result && typeof result.wire_version === "string" && result.wire_version !== "ornova/0.2") {
    validate(schema, { ...result, wire_version: "ornova/0.2" }); fail(422, "UNSUPPORTED_PROTOCOL");
  }
  validate(schema, result, invalidStatus); return result as T;
}
export function displayName(name: string) { if (new TextEncoder().encode(name).length > 128) fail(400,"INVALID_REQUEST","设备名超过 128 字节。"); }
export function pageSize(url: URL) {
  for (const key of url.searchParams.keys()) if (!["cursor","limit"].includes(key) || url.searchParams.getAll(key).length !== 1) fail(400,"INVALID_REQUEST");
  const raw = url.searchParams.get("limit");
  if (raw !== null && !/^(?:[1-9]|[1-4][0-9]|50)$/.test(raw)) fail(400,"INVALID_REQUEST");
  return raw === null ? 20 : Number(raw);
}
