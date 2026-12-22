import { useInfiniteQuery } from "@tanstack/react-query";
import { api, UnauthorizedError, type Vulnerability, type VulnerablePackage } from "@/api/client";
import { Button } from "@/components/ui/button";
import {
  FINDINGS_PAGE,
  filteredOut,
  joinPages,
  nextOffset,
  recordName,
  safeUrl,
  type VulnerabilityFilter,
} from "@/lib/vulnerabilities";
import { ExploitedBadge } from "./ExploitedBadge";
import { SeverityChip } from "./SeverityChip";

const retry = (count: number, err: Error) => !(err instanceof UnauthorizedError) && count < 3;

function Finding({ v }: { v: Vulnerability }) {
  const url = safeUrl(v.url);
  const name = recordName(v);
  const others = v.cve_ids.length - 1;
  return (
    <li className="flex min-w-0 flex-col gap-1 px-3 py-2">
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
        <span className="text-xs wrap-anywhere">
          {v.fixed_version === null ? (
            <span className="text-muted-foreground">No fix yet</span>
          ) : (
            <>
              Fixed in <span className="font-mono">{v.fixed_version}</span>
            </>
          )}
        </span>
      </div>
      {v.summary && <p className="text-muted-foreground wrap-anywhere">{v.summary}</p>}
    </li>
  );
}

/** The single findings of one source package, a page at a time. */
export function PackageFindings({
  token,
  id,
  pkg,
  filter,
  revision,
}: {
  token: string;
  id: string;
  pkg: VulnerablePackage;
  filter: VulnerabilityFilter;
  /** Changes when the server's findings may have. */
  revision: string;
}) {
  const source = pkg.source_name;
  const result = useInfiniteQuery({
    queryKey: ["vulnerability-findings", token, id, source, filter, revision],
    queryFn: ({ pageParam, signal }) =>
      api.agentFindings(
        token,
        id,
        { source_name: source, filter, limit: FINDINGS_PAGE, offset: pageParam },
        signal,
      ),
    initialPageParam: 0,
    getNextPageParam: (_last, pages) => nextOffset(pages),
    // A new revision is a new key; nothing else makes these out of date.
    staleTime: Number.POSITIVE_INFINITY,
    retry,
  });
  const pages = result.data?.pages ?? [];
  const findings = joinPages(pages);
  const total = pages.at(-1)?.total ?? 0;
  const hidden = filteredOut(pkg, filter);
  return (
    <div className="flex flex-col gap-2">
      {result.isPending && (
        <p className="text-muted-foreground" role="status">
          Loading findings…
        </p>
      )}
      {result.data && (
        <ul className="divide-y rounded-md border bg-background">
          {findings.map((v) => (
            <Finding key={`${v.id}/${v.installed_version}`} v={v} />
          ))}
          {findings.length === 0 && (
            <li className="px-3 py-2 text-muted-foreground">No findings match this filter.</li>
          )}
        </ul>
      )}
      {result.isError && (
        <div className="flex flex-wrap items-center gap-2" role="status">
          <p className="text-warn-text wrap-anywhere">
            Could not load the findings: {result.error.message}
          </p>
          <Button
            variant="outline"
            size="sm"
            disabled={result.isFetching}
            onClick={() => void (result.data ? result.fetchNextPage() : result.refetch())}
          >
            Retry
          </Button>
        </div>
      )}
      {hidden && <p className="text-xs text-muted-foreground">{hidden}</p>}
      {result.hasNextPage && !result.isError && (
        <Button
          variant="outline"
          size="sm"
          className="w-fit"
          disabled={result.isFetchingNextPage}
          onClick={() => void result.fetchNextPage()}
        >
          {result.isFetchingNextPage ? "Loading…" : `Show more (${findings.length} of ${total})`}
        </Button>
      )}
    </div>
  );
}
