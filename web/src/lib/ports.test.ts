import { describe, expect, it } from "vitest";
import type { ListeningPortOut } from "@/api/client";
import {
  addressText,
  groupPorts,
  PORTS_NOT_SEEN,
  portsNoLongerReported,
  portsSent,
  usualService,
} from "./ports";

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

describe("how current the list is", () => {
  const now = Date.parse("2026-12-22T10:11:00Z");
  const sent = "2026-12-22T10:00:00Z";

  it("does not read like a stale list on a host that sends only changes", () => {
    expect(portsSent(sent, true, now)).toBe(
      "checked with every heartbeat, sent when it changes (last 11m ago)",
    );
    expect(portsSent(null, true, now)).toBe("");
  });

  it("says when the running agent stopped reporting ports", () => {
    expect(portsNoLongerReported("ok", {})).toBe(true);
    expect(portsNoLongerReported("error", {})).toBe(true);
    // false is an agent that reports them and could not read the table.
    expect(portsNoLongerReported("ok", { listening_ports: false })).toBe(false);
    expect(portsNoLongerReported("ok", { listening_ports: true })).toBe(false);
    expect(portsNoLongerReported("not_reported", {})).toBe(false);
    expect(portsSent(sent, false, now)).toBe("last sent 11m ago");
  });
});

describe("PORTS_NOT_SEEN", () => {
  it("names the UDP ports that are left out", () => {
    expect(PORTS_NOT_SEEN).toContain("UDP");
  });
});
