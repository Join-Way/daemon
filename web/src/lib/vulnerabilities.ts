/** Filtering and honest wording for a host's vulnerability findings. */
import type {
  Vulnerability,
  VulnerabilityFindings,
  VulnerabilityList,
  VulnerabilitySummary,
  VulnerablePackage,
} from "@/api/client";
import { formatAgo } from "./format";

export const VULNERABILITY_FILTERS = ["fixable", "exploited", "all"] as const;
export type VulnerabilityFilter = (typeof VULNERABILITY_FILTERS)[number];

/** The packages with something to show under a filter, in the server's order. */
export function filterPackages(
  packages: VulnerablePackage[],
  filter: VulnerabilityFilter,
): VulnerablePackage[] {
  if (filter === "fixable") return packages.filter((p) => p.fixable > 0);
  if (filter === "exploited") return packages.filter((p) => p.known_exploited > 0);
  return packages;
}

const plural = (n: number) => (n === 1 ? "vulnerability" : "vulnerabilities");

/** What updating one package achieves. */
export function fixSummary({ fixable, total }: VulnerablePackage): string {
  if (fixable === 0) return `No fix yet for ${total} ${plural(total)}`;
  return `This update fixes ${fixable} of ${total} ${plural(total)}`;
}

/** Said under the "Can be fixed" filter, so it cannot hide an exploited finding silently. */
export function hiddenExploited(
  summary: VulnerabilitySummary,
  filter: VulnerabilityFilter,
): string | null {
  const count = summary.known_exploited - summary.exploited_fixable;
  if (filter !== "fixable" || count <= 0) return null;
  return `${count} exploited ${plural(count)} without a fix yet ${count === 1 ? "is" : "are"} hidden. See Exploited.`;
}

/** Findings asked for at a time: a kernel can have thousands. */
export const FINDINGS_PAGE = 50;

/** The offset of the page after those loaded; undefined when there is none. */
export function nextOffset(pages: VulnerabilityFindings[]): number | undefined {
  const loaded = pages.reduce((sum, p) => sum + p.vulnerabilities.length, 0);
  const last = pages.at(-1);
  // An empty page ends it even if the total says otherwise, so it cannot loop.
  if (!last || last.vulnerabilities.length === 0 || loaded >= last.total) return undefined;
  return loaded;
}

/** The findings of the loaded pages; one that moved between pages is listed once. */
export function joinPages(pages: VulnerabilityFindings[]): Vulnerability[] {
  const byKey = new Map<string, Vulnerability>();
  for (const v of pages.flatMap((p) => p.vulnerabilities)) {
    byKey.set(`${v.id}/${v.installed_version}`, v);
  }
  return [...byKey.values()];
}

/** How many of a package's findings the filter leaves out, said in its row. */
export function filteredOut(pkg: VulnerablePackage, filter: VulnerabilityFilter): string | null {
  if (filter === "fixable") {
    const count = pkg.total - pkg.fixable;
    return count > 0 ? `${count} without a fix yet ${count === 1 ? "is" : "are"} not shown.` : null;
  }
  if (filter === "exploited") {
    const count = pkg.total - pkg.known_exploited;
    return count > 0
      ? `${count} not known to be exploited ${count === 1 ? "is" : "are"} not shown.`
      : null;
  }
  return null;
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
  const found = list.summary.total > 0;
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
        text: `daemon cannot check this server for vulnerabilities: its distribution is not supported, or the vulnerability data does not cover this release. That does not mean it has none.${earlier}`,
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

/** Said beside the findings of a scan that could not include the kernel. */
export function kernelNotice(list: VulnerabilityList): string | null {
  const scanned = list.status === "ok" || (list.status === "error" && list.scanned_at !== null);
  if (!scanned || list.kernel_checked) return null;
  return "The running kernel was not checked: no installed package matches it.";
}

/** Said wherever "exploited: 0" would otherwise be read from a catalog never loaded. */
export const KEV_NOT_LOADED =
  "The list of exploited vulnerabilities has not been loaded, so none is marked as exploited.";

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
  unsupported: "This system or release is not covered",
  disabled: "Vulnerability scanning is switched off",
  error: "The last scan failed",
};
