import { describe, expect, it } from "vitest";
import type { ListeningPortOut } from "@/api/client";
import { addressText, groupPorts, usualService } from "./ports";

function port(
  number: number,
  address: string,
  scope: ListeningPortOut["scope"],
  extra: Partial<ListeningPortOut> = {},
): ListeningPortOut {
  return {
    protocol: "tcp",
    port: number,
    address,
    scope,
    first_seen_at: "2026-12-22T10:00:00Z",
    is_new: false,
    ...extra,
  };
}

describe("groupPorts", () => {
  it("shows both wildcard addresses as one row and splits by reach", () => {
    const groups = groupPorts([
      port(22, "0.0.0.0", "any"),
      port(22, "::", "any", { is_new: true, first_seen_at: "2026-12-21T10:00:00Z" }),
      port(5432, "127.0.0.1", "loopback"),
      port(9000, "10.0.0.2", "private"),
      port(8443, "203.0.113.5", "public"),
    ]);
    expect(groups.exposed.map((r) => r.port)).toEqual([22, 8443]);
    expect(groups.private.map((r) => r.port)).toEqual([9000]);
    expect(groups.loopback.map((r) => r.port)).toEqual([5432]);
    const [ssh] = groups.exposed;
    expect(ssh?.addresses).toEqual(["0.0.0.0", "::"]);
    expect(ssh?.newAddresses).toEqual(["::"]);
    expect(ssh?.firstSeen).toBe("2026-12-21T10:00:00Z");
    expect(ssh && addressText(ssh)).toBe("all addresses");
  });

  it("puts new ports first", () => {
    const groups = groupPorts([
      port(22, "0.0.0.0", "any"),
      port(4444, "0.0.0.0", "any", { is_new: true }),
    ]);
    expect(groups.exposed.map((r) => r.port)).toEqual([4444, 22]);
  });
});

describe("usualService", () => {
  it("guesses by protocol and number", () => {
    expect(usualService("tcp", 22)).toBe("SSH");
    expect(usualService("udp", 443)).toBe("HTTP/3");
    expect(usualService("udp", 22)).toBeNull();
    expect(usualService("tcp", 4444)).toBeNull();
  });
});
