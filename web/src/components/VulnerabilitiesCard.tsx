import { useQuery } from "@tanstack/react-query";
import { useMemo, useState } from "react";
import { api, UnauthorizedError, type Vulnerability } from "@/api/client";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { formatAgo } from "@/lib/format";
import {
  matchesFilter,
  recordName,
  safeUrl,
  scanNotice,
  sortVulnerabilities,
  VULNERABILITY_FILTERS,
  type VulnerabilityFilter,
} from "@/lib/vulnerabilities";
import { ExploitedBadge } from "./ExploitedBadge";
import { Segmented } from "./Segmented";
import { SeverityChip } from "./SeverityChip";

const retry = (count: number, err: Error) => !(err instanceof UnauthorizedError) && count < 3;
/** Rows shown before "Show all": an unpatched host has hundreds of findings. */
const PAGE = 50;
/** Binary packages named in a row before "and N more". */
const NAMED_PACKAGES = 6;

const FILTER_LABEL: Record<VulnerabilityFilter, string> = {
  fixable: "Can be fixed",
  exploited: "Exploited",
  all: "All",
};

const EMPTY: Record<VulnerabilityFilter, string> = {
  fixable: "None of these findings has a fix yet. They are listed under All.",
  exploited: "None of these findings is known to be exploited.",
  all: "No findings.",
};

function Finding({ v }: { v: Vulnerability }) {
  const url = safeUrl(v.url);
  const name = recordName(v);
  const others = v.cve_ids.length - 1;
  const more = v.packages.length - NAMED_PACKAGES;
  return (
    <li className="grid gap-x-6 gap-y-2 px-4 py-3 md:grid-cols-[minmax(0,1fr)_minmax(0,20rem)]">
      <div className="flex min-w-0 flex-col gap-1.5">
        <div className="flex flex-wrap items-center gap-2">
          {url ? (
            <a
              className="rounded-sm font-mono text-[13px] font-semibold underline underline-offset-2 wrap-anywhere"
              href={url}
              target="_blank"
              rel="noopener noreferrer"
            >
              {name}
            </a>
          ) : (
            <span className="font-mono text-[13px] font-semibold wrap-anywhere">{name}</span>
          )}
          {others > 0 && (
            <span className="text-xs text-muted-foreground" title={v.cve_ids.slice(1).join(", ")}>
              +{others} more
            </span>
          )}
          <SeverityChip severity={v.severity} />
          {v.known_exploited && <ExploitedBadge />}
        </div>
        {v.summary && <p className="text-muted-foreground wrap-anywhere">{v.summary}</p>}
      </div>
      <div className="flex min-w-0 flex-col gap-1">
        <span className="font-medium wrap-anywhere">{v.source_name}</span>
        <span className="font-mono text-xs wrap-anywhere">
          {v.installed_version}
          {" → "}
          {v.fixed_version ?? <span className="font-sans text-muted-foreground">No fix yet</span>}
        </span>
        <span className="text-xs text-muted-foreground wrap-anywhere" title={v.packages.join(", ")}>
          {v.packages.slice(0, NAMED_PACKAGES).join(", ")}
          {more > 0 && ` and ${more} more`}
        </span>
      </div>
    </li>
  );
}

/** Known vulnerabilities of one server's installed packages. */
export function VulnerabilitiesCard({
  token,
  id,
  now,
}: {
  token: string;
  id: string;
  now: number;
}) {
  const [filter, setFilter] = useState<VulnerabilityFilter>("fixable");
  const [showAll, setShowAll] = useState(false);
  const result = useQuery({
    queryKey: ["vulnerabilities", token, id],
    queryFn: ({ signal }) => api.agentVulnerabilities(token, id, signal),
    refetchInterval: 60_000,
    retry,
  });
  const data = result.data;
  const sorted = useMemo(() => sortVulnerabilities(data?.vulnerabilities ?? []), [data]);
  const shown = sorted.filter((v) => matchesFilter(v, filter));
  const unfixedExploited = sorted.filter((v) => v.known_exploited && v.fixed_version === null);
  const notice = data ? scanNotice(data, now) : null;

  return (
    <Card>
      <CardHeader>
        <CardTitle>Vulnerabilities</CardTitle>
        <CardDescription>
          Installed packages matched against OSV and the CISA list of exploited vulnerabilities
          {data?.status === "ok" && data.scanned_at
            ? ` · scanned ${formatAgo(data.scanned_at, now)}`
            : ""}
        </CardDescription>
      </CardHeader>
      <CardContent className="flex flex-col gap-4">
        {result.isPending && <p className="text-sm text-muted-foreground">Loading…</p>}
        {result.isError && (
          <p className="text-sm text-warn-text wrap-anywhere" role="status">
            Could not load vulnerabilities: {result.error.message}
          </p>
        )}
        {notice && (
          <p
            className={`text-sm wrap-anywhere ${notice.tone === "warning" ? "text-warn-text" : ""}`}
            role="status"
          >
            {notice.text}
          </p>
        )}
        {sorted.length > 0 && (
          <>
            <Segmented
              label="Show vulnerabilities"
              value={filter}
              options={VULNERABILITY_FILTERS.map((f) => ({
                value: f,
                label: FILTER_LABEL[f],
                count: sorted.filter((v) => matchesFilter(v, f)).length,
              }))}
              onChange={(f) => {
                setFilter(f);
                setShowAll(false);
              }}
            />
            {filter === "fixable" && unfixedExploited.length > 0 && (
              <p className="text-sm text-crit-text">
                {unfixedExploited.length} exploited without a fix yet, not in this list. See
                Exploited.
              </p>
            )}
            <ul className="divide-y rounded-lg border text-sm">
              {(showAll ? shown : shown.slice(0, PAGE)).map((v) => (
                <Finding key={`${v.id}/${v.source_name}/${v.installed_version}`} v={v} />
              ))}
              {shown.length === 0 && (
                <li className="px-4 py-3 text-center text-muted-foreground">{EMPTY[filter]}</li>
              )}
            </ul>
            {!showAll && shown.length > PAGE && (
              <Button
                variant="outline"
                size="sm"
                className="w-fit"
                onClick={() => setShowAll(true)}
              >
                Show all {shown.length}
              </Button>
            )}
          </>
        )}
      </CardContent>
    </Card>
  );
}
