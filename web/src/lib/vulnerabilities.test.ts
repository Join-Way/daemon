import { describe, expect, it } from "vitest";
import type { Vulnerability, VulnerabilityList, VulnerabilitySummary } from "@/api/client";
import { fleetCounts, recordName, safeUrl, scanNotice } from "./vulnerabilities";

const NOW = Date.parse("2026-12-22T12:00:00Z");

function makeVulnerability(overrides: Partial<Vulnerability> = {}): Vulnerability {
  return {
    id: "DEBIAN-CVE-2026-0001",
    cve_ids: ["CVE-2026-0001"],
    summary: "A flaw",
    severity: "medium",
    cvss_score: 5,
    source_name: "openssl",
    installed_version: "3.0.1-1",
    fixed_version: "3.0.1-2",
    packages: ["libssl3"],
    known_exploited: false,
    kev_added_at: null,
    url: "https://osv.dev/vulnerability/DEBIAN-CVE-2026-0001",
    first_seen_at: "2026-12-22T00:00:00Z",
    ...overrides,
  };
}

const summary: VulnerabilitySummary = {
  status: "ok",
  scanned_at: null,
  total: 0,
  critical: 0,
  high: 0,
  known_exploited: 0,
  fixable: 0,
  exploited_fixable: 0,
};

function makeList(overrides: Partial<VulnerabilityList> = {}, total = 0): VulnerabilityList {
  return {
    status: "ok",
    scanned_at: "2026-12-22T09:00:00Z",
    error: null,
    summary: { ...summary, total },
    kev_updated_at: null,
    packages: [],
    ...overrides,
  };
}

describe("recordName and safeUrl", () => {
  it("falls back to the OSV id without a CVE", () => {
    expect(recordName(makeVulnerability({ cve_ids: [], id: "RLSA-2026:1" }))).toBe("RLSA-2026:1");
  });

  it("links only to http and https", () => {
    expect(safeUrl("https://osv.dev/x")).toBe("https://osv.dev/x");
    expect(safeUrl("http://osv.dev/x")).toBe("http://osv.dev/x");
    expect(safeUrl("javascript:alert(1)")).toBeNull();
    expect(safeUrl("data:text/html,x")).toBeNull();
    expect(safeUrl("/relative")).toBeNull();
    expect(safeUrl("")).toBeNull();
  });
});

describe("scanNotice", () => {
  it("says nothing was found only after a successful scan with an empty list", () => {
    expect(scanNotice(makeList(), NOW)?.text).toMatch(/^No known vulnerabilities found/);
    expect(scanNotice(makeList({}, 1), NOW)).toBeNull();
    for (const status of ["pending", "unsupported", "disabled", "error"] as const) {
      const notice = scanNotice(makeList({ status, scanned_at: null }), NOW);
      expect(notice?.text).toBeTruthy();
      expect(notice?.text).not.toMatch(/no known vulnerabilities/i);
    }
  });

  it("gives the error, the last success and points at the earlier findings", () => {
    const list = makeList({ status: "error", error: "api.osv.dev: timeout" }, 1);
    expect(scanNotice(list, NOW)).toEqual({
      tone: "warning",
      text: "The last scan failed: api.osv.dev: timeout. The findings below are from the last successful scan, 3h ago.",
    });
  });

  it("tells an error with no earlier findings from one that never succeeded", () => {
    const failed = makeList({ status: "error", error: "boom" });
    expect(scanNotice(failed, NOW)?.text).toContain("3h ago and listed no findings");
    expect(scanNotice({ ...failed, scanned_at: null }, NOW)?.text).toContain(
      "No scan has succeeded yet",
    );
  });
});

describe("fleetCounts", () => {
  it("counts only for a current scan", () => {
    const counted = { ...summary, total: 9, critical: 2, high: 3, known_exploited: 1, fixable: 4 };
    expect(fleetCounts(counted)).toEqual({ exploited: 1, critical: 2 });
    expect(fleetCounts({ ...counted, status: "error" })).toBeNull();
    expect(fleetCounts({ ...counted, status: "pending" })).toBeNull();
  });
});
