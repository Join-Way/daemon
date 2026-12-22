/** Ordering, filtering and honest wording for a host's vulnerability findings. */
import type { Vulnerability, VulnerabilityList, VulnerabilitySummary } from "@/api/client";
import { formatAgo } from "./format";

export const VULNERABILITY_FILTERS = ["fixable", "exploited", "all"] as const;
export type VulnerabilityFilter = (typeof VULNERABILITY_FILTERS)[number];

const SEVERITY_ORDER: Record<Vulnerability["severity"], number> = {
  critical: 0,
  high: 1,
  medium: 2,
  low: 3,
  unknown: 4,
};

/** Known exploited first, then severity, then CVSS (a missing score goes last). */
export function sortVulnerabilities(list: readonly Vulnerability[]): Vulnerability[] {
  return [...list].sort(
    (a, b) =>
      Number(b.known_exploited) - Number(a.known_exploited) ||
      SEVERITY_ORDER[a.severity] - SEVERITY_ORDER[b.severity] ||
      (b.cvss_score ?? -1) - (a.cvss_score ?? -1) ||
      a.source_name.localeCompare(b.source_name) ||
      recordName(a).localeCompare(recordName(b)),
  );
}

export function matchesFilter(v: Vulnerability, filter: VulnerabilityFilter): boolean {
  if (filter === "fixable") return v.fixed_version !== null;
  if (filter === "exploited") return v.known_exploited;
  return true;
}

/** The CVE id people search for; the OSV id when the record has none. */
export function recordName(v: Vulnerability): string {
  return v.cve_ids[0] ?? v.id;
}

/** The URL if it is safe to link to: advisory data must not run scripts. */
export function safeUrl(url: string): string | null {
  try {
    const { protocol } = new URL(url);
    return protocol === "http:" || protocol === "https:" ? url : null;
  } catch {
    return null;
  }
}

export type ScanNotice = { tone: "info" | "warning"; text: string };

/**
 * What to say about the scan above the findings. Only a successful scan with
 * an empty list may say that nothing was found: every other state means daemon
 * does not know.
 */
export function scanNotice(list: VulnerabilityList, now: number): ScanNotice | null {
  const found = list.vulnerabilities.length > 0;
  const last = list.scanned_at ? formatAgo(list.scanned_at, now) : null;
  const earlier = found
    ? ` The findings below are from the last successful scan${last ? `, ${last}` : ""}.`
    : "";
  switch (list.status) {
    case "ok":
      return found
        ? null
        : {
            tone: "info",
            text: "No known vulnerabilities found in the installed packages. Packages from third-party repositories may be missed.",
          };
    case "pending":
      return {
        tone: "info",
        text: `The first scan has not finished, so nothing is known yet. If this does not change, update the agent: an older agent does not report its system version.${earlier}`,
      };
    case "unsupported":
      return {
        tone: "warning",
        text: `daemon cannot check this system for vulnerabilities yet. That does not mean it has none.${earlier}`,
      };
    case "disabled":
      return {
        tone: "info",
        text: `Vulnerability scanning is switched off on daemon-server (DAEMON_VULN_SCAN=false), so this server is not being checked.${earlier}`,
      };
    case "error": {
      const why = (list.error ?? "unknown error").replace(/\.$/, "");
      const since = found
        ? earlier
        : last
          ? ` The last successful scan was ${last} and listed no findings, which may no longer be true.`
          : " No scan has succeeded yet, so nothing is known about this server.";
      return { tone: "warning", text: `The last scan failed: ${why}.${since}` };
    }
  }
}

/** Counts for the fleet table; null when there is no current scan to count. */
export function fleetCounts(
  summary: VulnerabilitySummary,
): { exploited: number; critical: number } | null {
  if (summary.status !== "ok") return null;
  return { exploited: summary.known_exploited, critical: summary.critical };
}

/** Why the fleet table has no counts for a host. */
export const NO_COUNTS_REASON: Record<Exclude<VulnerabilitySummary["status"], "ok">, string> = {
  pending: "Not scanned yet",
  unsupported: "This system is not supported",
  disabled: "Vulnerability scanning is switched off",
  error: "The last scan failed",
};
