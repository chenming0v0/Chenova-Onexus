// SPDX-License-Identifier: AGPL-3.0-only
import { batch, live, sql } from "./db";
import { decodeCursor, encodeCursor } from "./cursor";
import { fail, json } from "./errors";
import { rate } from "./rate";
import { pageSize } from "./validation";
import { expireStatement } from "./session-store";
import type { Context, DeviceRow, SessionGrant } from "./types";
interface Event {requested_grant:SessionGrant;event_id:string;session_id:string;session_revision:number;event_type:string;created_at:number;expires_at:number}
export async function mailbox(c:Context) {
  const limit=pageSize(c.url),cursor=await decodeCursor(c,"mailbox"),self=c.principal!.device_id!;
  await rate(c,`mailbox:${self}`,1,2);
  const result=await batch<DeviceRow & Event>(c.env,[live(c),expireStatement(c,"initiator_id=? OR target_id=?",self,self),
    sql(c.env,"DELETE FROM events WHERE recipient=? AND expires_at<=?",self,c.now),
    sql(c.env,"SELECT *,CAST(pruned_through AS TEXT) AS pruned_through FROM devices WHERE device_id=?",self),
    sql(c.env,`SELECT CAST(event_id AS TEXT) AS event_id,session_id,session_revision,event_type,created_at,expires_at,requested_grant
      FROM events WHERE recipient=? AND event_id>CAST(? AS INTEGER) ORDER BY event_id LIMIT ?`,self,cursor?.position??"0",limit)]);
  const d=result[3].results[0];
  if(d.polling_until<=c.now)fail(410,"POLL_WINDOW_CLOSED");
  if(cursor&&BigInt(cursor.position)<BigInt(d.pruned_through))fail(410,"CURSOR_EXPIRED");
  const items=result[4].results,watermark=items.at(-1)?.event_id||cursor?.position||d.pruned_through;
  return json({items,next_cursor:await encodeCursor(c,"mailbox",watermark),poll_after_ms:2000,polling_until:d.polling_until});
}
