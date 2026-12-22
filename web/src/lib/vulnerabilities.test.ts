import { describe, expect, it } from "vitest";
import type {
  Vulnerability,
  VulnerabilityFindings,
  VulnerabilityList,
  VulnerabilitySummary,
  VulnerablePackage,
} from "@/api/client";
import {
  filteredOut,
  filterPackages,
  fixSummary,
  fleetCounts,
  hiddenExploited,
  joinPages,
  kernelNotice,
  nextOffset,
  recordName,
  safeUrl,
  scanNotice,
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

const summary: VulnerabilitySummary = {
  status: "ok",
  scanned_at: null,
  total: 0,
  critical: 0,
  high: 0,
  known_exploited: 0,
  fixable: 0,
  exploited_fixable: 0,
  kev_loaded: true,
};

function makeList(overrides: Partial<VulnerabilityList> = {}, total = 0): VulnerabilityList {
  return {
    status: "ok",
    scanned_at: "2026-12-22T09:00:00Z",
    error: null,
    summary: { ...summary, total },
    kev_updated_at: null,
    kernel_checked: true,
    packages: [],
    ...overrides,
  };
}

describe("kernelNotice", () => {
  it("speaks only about a scan that left the kernel out", () => {
    const unchecked = { kernel_checked: false };
    expect(kernelNotice(makeList(unchecked))).toContain("running kernel was not checked");
    expect(kernelNotice(makeList())).toBeNull();
    expect(
      kernelNotice(makeList({ ...unchecked, status: "pending", scanned_at: null })),
    ).toBeNull();
    expect(kernelNotice(makeList({ ...unchecked, status: "error", scanned_at: null }))).toBeNull();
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
    expect(scanNotice(makeList({}, 1), NOW)).toBeNull();
    for (const status of ["pending", "unsupported", "disabled", "error"] as const) {
      const notice = scanNotice(makeList({ status, scanned_at: null }), NOW);
      expect(notice?.text).toBeTruthy();
      expect(notice?.text).not.toMatch(/no known vulnerabilities/i);
    }
  });

  it("does not blame the distribution alone for unsupported", () => {
    const notice = scanNotice(makeList({ status: "unsupported", scanned_at: null }), NOW);
    expect(notice?.text).toContain("does not cover this release");
    expect(notice?.text).toContain("does not mean it has none");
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

function makePackage(overrides: Partial<VulnerablePackage> = {}): VulnerablePackage {
  return {
    source_name: "openssl",
    installed_version: "3.0.1-1",
    packages: ["libssl3"],
    total: 5,
    critical: 0,
    high: 0,
    known_exploited: 0,
    fixable: 3,
    fix_command: "apt-get install --only-upgrade libssl3",
    needs_reboot: false,
    ...overrides,
  };
}

describe("filterPackages", () => {
  const packages = [
    makePackage({ source_name: "a", fixable: 2 }),
    makePackage({ source_name: "b", fixable: 0, known_exploited: 1 }),
    makePackage({ source_name: "c", fixable: 0 }),
  ];
  const names = (list: VulnerablePackage[]) => list.map((p) => p.source_name);

  it("keeps the server's order under every filter", () => {
    expect(names(filterPackages(packages, "fixable"))).toEqual(["a"]);
    expect(names(filterPackages(packages, "exploited"))).toEqual(["b"]);
    expect(names(filterPackages(packages, "all"))).toEqual(["a", "b", "c"]);
  });
});

describe("fixSummary", () => {
  it("says how much one update closes, and when there is none", () => {
    expect(fixSummary(makePackage())).toBe("This update fixes 3 of 5 vulnerabilities");
    expect(fixSummary(makePackage({ fixable: 1, total: 1 }))).toBe(
      "This update fixes 1 of 1 vulnerability",
    );
    expect(fixSummary(makePackage({ fixable: 0 }))).toBe("No fix yet for 5 vulnerabilities");
  });
});

describe("hiddenExploited", () => {
  const counted = { ...summary, known_exploited: 3, exploited_fixable: 1 };

  it("speaks only while the fixable filter hides exploited findings", () => {
    expect(hiddenExploited(counted, "fixable")).toBe(
      "2 exploited vulnerabilities without a fix yet are hidden. See Exploited.",
    );
    expect(hiddenExploited({ ...counted, exploited_fixable: 2 }, "fixable")).toContain("is hidden");
    expect(hiddenExploited(counted, "all")).toBeNull();
    expect(hiddenExploited({ ...counted, exploited_fixable: 3 }, "fixable")).toBeNull();
  });
});

describe("finding pages", () => {
  const page = (ids: string[], total: number): VulnerabilityFindings => ({
    total,
    vulnerabilities: ids.map((id) => makeVulnerability({ id })),
  });

  it("asks for the next offset until the total is loaded", () => {
    expect(nextOffset([page(["a", "b"], 3)])).toBe(2);
    expect(nextOffset([page(["a", "b"], 3), page(["c"], 3)])).toBeUndefined();
    expect(nextOffset([page([], 0)])).toBeUndefined();
    expect(nextOffset([page(["a"], 9), page([], 9)])).toBeUndefined();
    expect(nextOffset([])).toBeUndefined();
  });

  it("lists a finding that moved between pages once", () => {
    const joined = joinPages([page(["a", "b"], 3), page(["b", "c"], 3)]);
    expect(joined.map((v) => v.id)).toEqual(["a", "b", "c"]);
  });
});

describe("filteredOut", () => {
  it("counts what the filter leaves out of a package", () => {
    const pkg = makePackage({ total: 5, fixable: 3, known_exploited: 1 });
    expect(filteredOut(pkg, "fixable")).toBe("2 without a fix yet are not shown.");
    expect(filteredOut(pkg, "exploited")).toBe("4 not known to be exploited are not shown.");
    expect(filteredOut(pkg, "all")).toBeNull();
    expect(filteredOut(makePackage({ total: 3, fixable: 3 }), "fixable")).toBeNull();
  });
});
