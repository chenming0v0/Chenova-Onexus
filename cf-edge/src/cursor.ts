// SPDX-License-Identifier: AGPL-3.0-only
import { b64, bytes, decode } from "./crypto";
import { instance } from "./db";
import { fail } from "./errors";
import type { Context } from "./types";
interface Cursor { subject: string; resource: string; position: string; time: number; expires: number }
async function key(c: Context) { return crypto.subtle.importKey("raw",decode((await instance(c.env)).cursor_key,32),{name:"HMAC",hash:"SHA-256"},false,["sign","verify"]); }
const subject = (c: Context) => `${c.principal!.account_id}:${c.principal!.device_id || "account"}`;
export async function encodeCursor(c: Context, resource: string, position: string, time = 0) {
  const data=bytes(JSON.stringify({subject:subject(c),resource,position,time,expires:c.now+300}));
  const sig = new Uint8Array(await crypto.subtle.sign("HMAC",await key(c),data));
  return b64(new Uint8Array([...sig,...data]));
}
export async function decodeCursor(c: Context, resource: string): Promise<Cursor | undefined> {
  const raw=c.url.searchParams.get("cursor"); if (raw===null) return;
  if (!/^[A-Za-z0-9_-]{1,512}$/.test(raw)) fail(400,"INVALID_REQUEST");
  try {
    const data=decode(raw);
    if (!await crypto.subtle.verify("HMAC",await key(c),data.slice(0,32),data.slice(32))) throw Error();
    const value=JSON.parse(new TextDecoder().decode(data.slice(32))) as Cursor;
    if(value.subject!==subject(c)||value.resource!==resource||value.expires<=c.now) throw Error();
    return value;
  } catch { return fail(410,"CURSOR_EXPIRED","游标已失效，请恢复会话快照。"); }
}
