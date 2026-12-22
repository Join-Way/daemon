import { describe, expect, it } from "vitest";
import type { Vulnerability, VulnerabilityList, VulnerabilitySummary } from "@/api/client";
import {
  fleetCounts,
  matchesFilter,
  recordName,
  safeUrl,
  scanNotice,
  sortVulnerabilities,
} from "./vulnerabilities";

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

function makeList(overrides: Partial<VulnerabilityList> = {}): VulnerabilityList {
  return {
    status: "ok",
    scanned_at: "2026-12-22T09:00:00Z",
    error: null,
    vulnerabilities: [],
    ...overrides,
  };
}

describe("sortVulnerabilities", () => {
  it("orders by exploited, then severity, then CVSS with no score last", () => {
    const v = (id: string, o: Partial<Vulnerability>) => makeVulnerability({ cve_ids: [id], ...o });
    const input = [
      v("unknown", { severity: "unknown", cvss_score: 9.9 }),
      v("high-unscored", { severity: "high", cvss_score: null }),
      v("high-7", { severity: "high", cvss_score: 7 }),
      v("high-8", { severity: "high", cvss_score: 8 }),
      v("critical", { severity: "critical", cvss_score: 9 }),
      v("exploited-low", { severity: "low", cvss_score: 2, known_exploited: true }),
    ];
    expect(sortVulnerabilities(input).map(recordName)).toEqual([
      "exploited-low",
      "critical",
      "high-8",
      "high-7",
      "high-unscored",
      "unknown",
    ]);
    expect(input[0]?.cve_ids).toEqual(["unknown"]); // the input is not reordered
  });
});

describe("matchesFilter", () => {
  it("separates fixable and exploited findings", () => {
    const unfixed = makeVulnerability({ fixed_version: null, known_exploited: true });
    expect(matchesFilter(unfixed, "fixable")).toBe(false);
    expect(matchesFilter(unfixed, "exploited")).toBe(true);
    expect(matchesFilter(unfixed, "all")).toBe(true);
    expect(matchesFilter(makeVulnerability(), "fixable")).toBe(true);
    expect(matchesFilter(makeVulnerability(), "exploited")).toBe(false);
  });
});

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
    expect(scanNotice(makeList({ vulnerabilities: [makeVulnerability()] }), NOW)).toBeNull();
    for (const status of ["pending", "unsupported", "disabled", "error"] as const) {
      const notice = scanNotice(makeList({ status, scanned_at: null }), NOW);
      expect(notice?.text).toBeTruthy();
      expect(notice?.text).not.toMatch(/no known vulnerabilities/i);
    }
  });

  it("gives the error, the last success and points at the earlier findings", () => {
    const list = makeList({
      status: "error",
      error: "api.osv.dev: timeout",
      vulnerabilities: [makeVulnerability()],
    });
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
    const summary: VulnerabilitySummary = {
      status: "ok",
      scanned_at: null,
      total: 9,
      critical: 2,
      high: 3,
      known_exploited: 1,
      fixable: 4,
    };
    expect(fleetCounts(summary)).toEqual({ exploited: 1, critical: 2 });
    expect(fleetCounts({ ...summary, status: "error" })).toBeNull();
    expect(fleetCounts({ ...summary, status: "pending" })).toBeNull();
  });
});
