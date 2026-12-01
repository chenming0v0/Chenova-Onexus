// SPDX-License-Identifier: AGPL-3.0-only
import { it, expect } from "vitest";
import { decode } from "../src/crypto";
import { issueTicket, probePacketBytes } from "../src/punch-ticket";
import fixture from "../../tests/fixtures/punch.json";

for (const vector of fixture.cases) {
  it(`跨语言票据及完整 STUN 字节预算：${vector.name}`, async () => {
    const configured = vector.configured.map(endpoint => {
      expect(endpoint.transport).toBe("udp");
      return { ...endpoint, transport: "udp" as const };
    });
    const operation = issueTicket(decode(fixture.secret), fixture.claims, configured);
    if (vector.ticket === null) {
      await expect(operation).rejects.toMatchObject({ status: 503, code: "PUNCH_UNAVAILABLE" });
      return;
    }
    const result = await operation;
    expect(result.ticket).toBe(vector.ticket);
    expect(result.endpoints).toEqual(vector.endpoints);
    const packet = Buffer.from(vector.packet_hex!, "hex");
    expect(probePacketBytes(result.ticket)).toBe(packet.length);
    expect(packet.length).toBe(vector.packet_bytes);
    expect(packet.length).toBeLessThanOrEqual(576);
    expect(packet.readUInt16BE(2)).toBe(packet.length - 20);
    expect(packet.subarray(24, 24 + packet.readUInt16BE(22)).toString()).toBe(result.ticket);
    expect(packet.readUInt16BE(packet.length - 8)).toBe(0x8028);
  });
}
