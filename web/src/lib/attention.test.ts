import { describe, expect, it } from "vitest";
import type { AgentSummary, AlertOut, CheckOut } from "@/api/client";
import { attentionItems, shellQuote } from "./attention";

const NOW = Date.parse("2026-12-14T12:00:00Z");

const BASE_METRICS: NonNullable<AgentSummary["last_metrics"]> = {
  uptime_seconds: 3600,
  load1: 0.2,
  cpu_count: 2,
  mem_total_bytes: 4_000_000_000,
  mem_available_bytes: 2_000_000_000,
  disk_total_bytes: 100_000_000_000,
  disk_free_bytes: 60_000_000_000,
  received_at: "2026-12-14T11:59:45Z",
};

function makeAgent(overrides: Partial<AgentSummary> = {}): AgentSummary {
  return {
    id: "agent-1",
    hostname: "web-1",
    os: "Debian 12",
    kernel: "6.1.0",
    arch: "amd64",
    agent_version: "0.1.0",
    status: "online",
    created_at: "2026-12-01T00:00:00Z",
    last_seen_at: "2026-12-14T11:59:45Z",
    last_metrics: BASE_METRICS,
    capabilities: {},
    package_count: 100,
    packages_updated_at: "2026-12-14T11:30:00Z",
    update_count: 0,
    security_update_count: 0,
    major_update_count: 0,
    reboot_required: false,
    package_manager: "apt",
    oldest_security_update_at: null,
    reboot_required_since: null,
    vulnerabilities: {
      status: "pending",
      scanned_at: null,
      total: 0,
      critical: 0,
      high: 0,
      known_exploited: 0,
      fixable: 0,
      exploited_fixable: 0,
      kev_loaded: true,
    },
    ...overrides,
  };
}

function makeAlert(overrides: Partial<AlertOut> = {}): AlertOut {
  return {
    id: 1,
    kind: "disk_usage",
    severity: "warning",
    subject: "web-1",
    details: {},
    opened_at: "2026-12-14T10:00:00Z",
    resolved_at: null,
    ...overrides,
  };
}

function makeCheck(overrides: Partial<CheckOut> = {}): CheckOut {
  return {
    id: "check-1",
    name: "Shop",
    url: "https://shop.example.com/",
    interval_seconds: 60,
    created_at: "2026-12-01T00:00:00Z",
    status: "up",
    consecutive_failures: 0,
    last_checked_at: "2026-12-14T11:59:30Z",
    last_http_status: 200,
    last_latency_ms: 42,
    last_error: null,
    cert_expires_at: null,
    cert_error: null,
    domain: "example.com",
    domain_expires_at: null,
    domain_error: null,
    uptime_24h: 100,
    ...overrides,
  };
}

describe("shellQuote", () => {
  it("wraps values in single quotes and escapes single quotes safely", () => {
    expect(shellQuote("https://example.com/?a=1&b=2")).toBe("'https://example.com/?a=1&b=2'");
    expect(shellQuote("it's$(rm -rf /)")).toBe("'it'\\''s$(rm -rf /)'");
  });
});

describe("attentionItems", () => {
  it("groups multiple offline hosts into one critical item, longest silent first", () => {
    const a1 = makeAgent({
      id: "1",
      hostname: "api-1",
      status: "offline",
      last_seen_at: "2026-12-14T11:50:00Z",
    });
    const a2 = makeAgent({
      id: "2",
      hostname: "db-1",
      status: "offline",
      last_seen_at: "2026-12-14T11:00:00Z",
    });

    const items = attentionItems([a1, a2], [], [], NOW);
    expect(items).toHaveLength(1);
    expect(items[0]).toMatchObject({
      key: "agent_offline:fleet",
      severity: "critical",
      title: "2 servers stopped reporting",
      age: "longest 1h",
      agentIds: ["2", "1"],
    });
  });

  it("uses open disk_usage alert age and skips metrics for offline hosts", () => {
    const onlineFull = makeAgent({
      id: "1",
      hostname: "db-1",
      last_metrics: {
        ...BASE_METRICS,
        disk_total_bytes: 100,
        disk_free_bytes: 5,
      },
    });
    const offlineFull = makeAgent({
      id: "2",
      hostname: "db-2",
      status: "offline",
      last_seen_at: "2026-12-14T11:00:00Z",
      last_metrics: {
        ...BASE_METRICS,
        disk_total_bytes: 100,
        disk_free_bytes: 1,
      },
    });
    const diskAlert = makeAlert({
      kind: "disk_usage",
      severity: "critical",
      subject: "db-1",
      opened_at: "2026-12-14T09:00:00Z",
    });

    const items = attentionItems([onlineFull, offlineFull], [diskAlert], [], NOW);
    expect(items.map((i) => i.key)).toEqual(["agent_offline:2", "disk:1"]);
    expect(items[1]).toMatchObject({
      severity: "critical",
      title: "db-1 disk at 95%",
      age: "3h",
    });
  });

  it("shows disk only while the server holds an open alert, with the alert's severity", () => {
    const full = makeAgent({
      last_metrics: { ...BASE_METRICS, disk_total_bytes: 100, disk_free_bytes: 5 },
    });
    // 95% used but no alert: the server's thresholds decide, not the dashboard.
    expect(attentionItems([full], [], [], NOW)).toEqual([]);
    const alert = makeAlert({ severity: "warning", subject: "web-1" });
    const items = attentionItems([full], [alert], [], NOW);
    expect(items).toHaveLength(1);
    expect(items[0]).toMatchObject({ key: "disk:agent-1", severity: "warning" });
    // A resolved alert shows nothing.
    const resolved = makeAlert({ resolved_at: "2026-12-14T11:00:00Z" });
    expect(attentionItems([full], [resolved], [], NOW)).toEqual([]);
  });

  it("suggests yum for yum hosts and deduplicates upgrade commands across hosts", () => {
    const h1 = makeAgent({
      id: "1",
      hostname: "r1",
      package_manager: "yum",
      security_update_count: 2,
    });
    const h2 = makeAgent({
      id: "2",
      hostname: "r2",
      package_manager: "dnf",
      security_update_count: 1,
    });
    const h3 = makeAgent({
      id: "3",
      hostname: "u1",
      package_manager: "apt",
      security_update_count: 3,
    });

    const items = attentionItems([h1, h2, h3], [], [], NOW);
    expect(items).toHaveLength(1);
    expect(items[0]).toMatchObject({
      key: "security_updates:fleet",
      title: "6 security updates waiting",
      commands: [
        "sudo apt-get update && sudo apt-get upgrade",
        "sudo dnf upgrade --security",
        "sudo yum update --security",
      ],
    });
  });

  it("sorts critical items before warnings in urgency order", () => {
    const rebootHost = makeAgent({ id: "1", hostname: "app-1", reboot_required: true });
    const downSite = makeCheck({ id: "c1", name: "API", status: "down", last_error: "HTTP 502" });
    const certAlert = makeAlert({
      id: 2,
      kind: "cert_expiring",
      severity: "warning",
      subject: "Shop",
      details: { url: "https://shop.example.com/", days_left: 5 },
    });

    const items = attentionItems([rebootHost], [certAlert], [downSite], NOW);
    expect(items.map((i) => i.key)).toEqual([
      "site_down:c1",
      "cert_expiring:Shop",
      "reboot_required:1",
    ]);
  });

  it("lists only exploited vulnerabilities, in one item, even after a failed scan", () => {
    const summary = (o: Partial<AgentSummary["vulnerabilities"]>) => ({
      ...makeAgent().vulnerabilities,
      status: "ok" as const,
      ...o,
    });
    const host = (id: string, o: Partial<AgentSummary["vulnerabilities"]>) =>
      makeAgent({ id, hostname: `h${id}`, vulnerabilities: summary(o) });
    // Critical but not exploited, or numbers that are not from a scan: quiet.
    expect(
      attentionItems(
        [
          host("1", { total: 40, critical: 7, fixable: 30 }),
          host("2", { status: "disabled", known_exploited: 1 }),
        ],
        [],
        [],
        NOW,
      ),
    ).toEqual([]);

    const items = attentionItems(
      [
        host("1", { known_exploited: 1, exploited_fixable: 1 }),
        host("2", { status: "error", known_exploited: 5, exploited_fixable: 3 }),
      ],
      [],
      [makeCheck({ status: "down" })],
      NOW,
    );
    expect(items.map((i) => i.key)).toEqual([
      "site_down:check-1",
      "exploited_vulnerabilities:fleet",
    ]);
    expect(items[1]).toMatchObject({
      severity: "critical",
      title: "4 exploited vulnerabilities have a fix",
      agentIds: ["2", "1"],
      link: { label: "Open h2" },
      commands: [],
    });
    expect(items[1]?.text).toBe(
      "h2 3, h1 1. Listed by CISA as used in real attacks. Open the server for the update commands. 2 more have no fix yet (h2 2).",
    );
  });

  it("says the exploited list is missing instead of implying there is nothing", () => {
    const host = (status: "ok" | "pending") =>
      makeAgent({
        vulnerabilities: { ...makeAgent().vulnerabilities, status, total: 40, kev_loaded: false },
      });
    expect(attentionItems([host("pending")], [], [], NOW)).toEqual([]);
    const items = attentionItems([host("ok")], [], [], NOW);
    expect(items.map((i) => [i.key, i.severity])).toEqual([["kev_not_loaded:fleet", "warning"]]);
    expect(items[0]?.text).toContain("not been loaded");
  });

  it("warns, without offering an update, when no exploited vulnerability has a fix", () => {
    const agent = makeAgent({
      vulnerabilities: { ...makeAgent().vulnerabilities, status: "ok", known_exploited: 1 },
    });
    const [item] = attentionItems([agent], [], [], NOW);
    expect(item).toMatchObject({
      severity: "warning",
      title: "1 exploited vulnerability has no fix yet",
      commands: [],
    });
    expect(item?.text).toContain("nothing to update to yet");
    expect(item?.text).not.toContain("command");
  });
});

describe("new listening ports", () => {
  const alert = (id: number, count: number, ports: number[], opened: string) =>
    makeAlert({
      id,
      kind: "new_listening_ports",
      opened_at: opened,
      details: {
        agent_id: "agent-1",
        count,
        ports: ports.map((port) => ({ protocol: "tcp", port, address: "", scope: "any" })),
      },
    });

  it("counts a port once when it listens on two addresses", () => {
    const two = makeAlert({
      id: 1,
      kind: "new_listening_ports",
      details: {
        agent_id: "agent-1",
        count: 2,
        ports: ["203.0.113.5", "2001:db8::5"].map((address) => ({
          protocol: "tcp",
          port: 80,
          address,
          scope: "public",
        })),
      },
    });
    const items = attentionItems([makeAgent()], [two], [], NOW);
    expect(items[0]?.title).toBe("web-1 has 1 new listening port");
  });
  it("is one item per server, however many alerts it has", () => {
    const items = attentionItems(
      [makeAgent()],
      [
        alert(1, 2, [4444, 5555], "2026-12-14T09:00:00Z"),
        alert(2, 1, [6666], "2026-12-14T11:00:00Z"),
      ],
      [],
      NOW,
    );
    expect(items).toHaveLength(1);
    expect(items[0]?.key).toBe("new_listening_ports:agent-1");
    expect(items[0]?.title).toBe("web-1 has 3 new listening ports");
    expect(items[0]?.text).toMatch(/^tcp 4444, tcp 5555, tcp 6666\. /);
    expect(items[0]?.age).toBe("3h");
  });

  it("is not listed once resolved, or for another server", () => {
    const resolved = {
      ...alert(1, 1, [4444], "2026-12-14T09:00:00Z"),
      resolved_at: "2026-12-14T10:00:00Z",
    };
    expect(attentionItems([makeAgent()], [resolved], [], NOW)).toEqual([]);
    const other = alert(2, 1, [4444], "2026-12-14T09:00:00Z");
    expect(attentionItems([makeAgent({ id: "agent-2" })], [other], [], NOW)).toEqual([]);
  });
});
