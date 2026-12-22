import { useQuery } from "@tanstack/react-query";
import { useState } from "react";
import { api, UnauthorizedError } from "@/api/client";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { formatAgo } from "@/lib/format";
import {
  filterPackages,
  hiddenExploited,
  KEV_NOT_LOADED,
  kernelNotice,
  scanNotice,
  VULNERABILITY_FILTERS,
  type VulnerabilityFilter,
} from "@/lib/vulnerabilities";
import { Segmented } from "./Segmented";
import { VulnerablePackageRow } from "./VulnerablePackageRow";

const retry = (count: number, err: Error) => !(err instanceof UnauthorizedError) && count < 3;
/** Packages shown before "Show all". */
const PAGE = 20;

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
  const [open, setOpen] = useState<ReadonlySet<string>>(new Set());
  const result = useQuery({
    queryKey: ["vulnerabilities", token, id],
    queryFn: ({ signal }) => api.agentVulnerabilities(token, id, signal),
    refetchInterval: 60_000,
    retry,
  });
  const data = result.data;
  const summary = data?.summary;
  const packages = filterPackages(data?.packages ?? [], filter);
  const hidden = summary ? hiddenExploited(summary, filter) : null;
  // Opened findings are read again when this changes, not on a timer.
  const revision = `${data?.scanned_at ?? ""}/${data?.kev_updated_at ?? ""}`;
  const toggle = (name: string) =>
    setOpen((before) => {
      const next = new Set(before);
      if (!next.delete(name)) next.add(name);
      return next;
    });
  const notice = data ? scanNotice(data, now) : null;
  const counts: Record<VulnerabilityFilter, number> = {
    fixable: summary?.fixable ?? 0,
    exploited: summary?.known_exploited ?? 0,
    all: summary?.total ?? 0,
  };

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
          <div className="flex flex-wrap items-center gap-2 text-sm" role="status">
            <p className="text-warn-text wrap-anywhere">
              Could not load vulnerabilities: {result.error.message}
            </p>
            <Button variant="outline" size="sm" onClick={() => void result.refetch()}>
              Retry
            </Button>
          </div>
        )}
        {notice && (
          <p
            className={`text-sm wrap-anywhere ${notice.tone === "warning" ? "text-warn-text" : ""}`}
            role="status"
          >
            {notice.text}
          </p>
        )}
        {data && kernelNotice(data) && (
          <p className="text-sm text-warn-text">{kernelNotice(data)}</p>
        )}
        {counts.all > 0 && summary && !summary.kev_loaded && (
          <p className="text-sm text-warn-text">{KEV_NOT_LOADED}</p>
        )}
        {counts.all > 0 && (
          <>
            <Segmented
              label="Show vulnerabilities"
              value={filter}
              options={VULNERABILITY_FILTERS.map((f) => ({
                value: f,
                label: FILTER_LABEL[f],
                count: counts[f],
              }))}
              onChange={(f) => {
                setFilter(f);
                setShowAll(false);
              }}
            />
            {hidden && <p className="text-sm text-crit-text">{hidden}</p>}
            <ul className="divide-y rounded-lg border text-sm">
              {(showAll ? packages : packages.slice(0, PAGE)).map((p) => (
                <VulnerablePackageRow
                  key={p.source_name}
                  pkg={p}
                  token={token}
                  id={id}
                  filter={filter}
                  revision={revision}
                  open={open.has(p.source_name)}
                  onToggle={() => toggle(p.source_name)}
                />
              ))}
              {packages.length === 0 && (
                <li className="px-4 py-3 text-center text-muted-foreground">
                  {filter === "exploited" && !summary?.kev_loaded ? KEV_NOT_LOADED : EMPTY[filter]}
                </li>
              )}
            </ul>
            {!showAll && packages.length > PAGE && (
              <Button
                variant="outline"
                size="sm"
                className="w-fit"
                onClick={() => setShowAll(true)}
              >
                Show all {packages.length} packages
              </Button>
            )}
          </>
        )}
      </CardContent>
    </Card>
  );
}
