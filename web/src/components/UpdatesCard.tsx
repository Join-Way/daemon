import { useMemo, useState } from "react";
import type { PackageUpdateOut, UpdateStatus } from "@/api/client";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import { formatAgo } from "@/lib/format";

/** Package lists older than this probably miss updates. */
export const STALE_METADATA_DAYS = 7;

/** Rows shown before "Show all". */
const PAGE = 50;

const FILTERS = ["all", "security", "major"] as const;
type Filter = (typeof FILTERS)[number];

const FILTER_LABEL: Record<Filter, string> = {
  all: "All",
  security: "Security",
  major: "Major",
};

function matches(u: PackageUpdateOut, filter: Filter, query: string): boolean {
  if (filter === "security" && u.security !== true) return false;
  if (filter === "major" && !u.major) return false;
  return query === "" || u.name.toLowerCase().includes(query);
}

/** Pending updates of one server: what, from where, since when. */
export function UpdatesCard({ status, now }: { status: UpdateStatus; now: number }) {
  const [filter, setFilter] = useState<Filter>("all");
  const [query, setQuery] = useState("");
  const [showAll, setShowAll] = useState(false);
  const updates = status.updates;
  const shown = useMemo(
    () => updates.filter((u) => matches(u, filter, query.trim().toLowerCase())),
    [updates, filter, query],
  );
  const counts: Record<Filter, number> = {
    all: updates.length,
    security: updates.filter((u) => u.security === true).length,
    major: updates.filter((u) => u.major).length,
  };
  const securityKnown = updates.length === 0 || updates.some((u) => u.security !== null);

  return (
    <Card>
      <CardHeader>
        <CardTitle>Pending updates</CardTitle>
        <CardDescription>
          {status.checked_at === null
            ? "The agent has not reported updates yet."
            : `${status.manager ?? "package manager"} · checked ${formatAgo(status.checked_at, now)}` +
              (status.metadata_refreshed_at
                ? ` · package lists refreshed ${formatAgo(status.metadata_refreshed_at, now)}`
                : "")}
        </CardDescription>
      </CardHeader>
      <CardContent className="flex flex-col gap-4">
        {status.checked_at !== null && updates.length === 0 && status.error === null && (
          <p className="text-sm">Everything is up to date, as far as the package lists know.</p>
        )}
        {updates.length > 0 && (
          <>
            <div className="flex flex-wrap items-center gap-2">
              {FILTERS.map((f) => (
                <Button
                  key={f}
                  size="sm"
                  variant={filter === f ? "default" : "outline"}
                  onClick={() => setFilter(f)}
                  disabled={f === "security" && !securityKnown}
                  title={
                    f === "security" && !securityKnown
                      ? "This package manager does not mark security updates"
                      : undefined
                  }
                >
                  {FILTER_LABEL[f]}
                  <span className="tabular-nums opacity-70">
                    {f === "security" && !securityKnown ? "?" : counts[f]}
                  </span>
                </Button>
              ))}
              <Input
                className="ml-auto h-8 w-56"
                placeholder="Search packages"
                aria-label="Search pending updates"
                value={query}
                onChange={(e) => setQuery(e.target.value)}
              />
            </div>
            <div className="rounded-lg border">
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>Package</TableHead>
                    <TableHead>Installed</TableHead>
                    <TableHead>Available</TableHead>
                    <TableHead>Repository</TableHead>
                    <TableHead className="text-right">Waiting</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {(showAll ? shown : shown.slice(0, PAGE)).map((u) => (
                    <TableRow key={`${u.name}/${u.arch}`}>
                      <TableCell>
                        <div className="flex flex-wrap items-center gap-1.5">
                          <span className="font-medium">{u.name}</span>
                          {u.arch && (
                            <span className="text-muted-foreground text-xs">{u.arch}</span>
                          )}
                          {u.security === true && <Badge variant="destructive">security</Badge>}
                          {u.major && (
                            <Badge
                              variant="outline"
                              title="The major version changes: read the changelog before upgrading"
                            >
                              major
                            </Badge>
                          )}
                        </div>
                      </TableCell>
                      <TableCell className="font-mono text-xs">
                        {u.current_version ?? (
                          <span className="text-muted-foreground font-sans">new package</span>
                        )}
                      </TableCell>
                      <TableCell className="font-mono text-xs">{u.candidate_version}</TableCell>
                      <TableCell
                        className="text-muted-foreground max-w-64 truncate text-xs"
                        title={u.origin}
                      >
                        {u.origin || "—"}
                      </TableCell>
                      <TableCell className="text-muted-foreground text-right text-xs">
                        {formatAgo(u.first_seen_at, now).replace(" ago", "")}
                      </TableCell>
                    </TableRow>
                  ))}
                  {shown.length === 0 && (
                    <TableRow>
                      <TableCell colSpan={5} className="text-muted-foreground text-center">
                        No pending updates match.
                      </TableCell>
                    </TableRow>
                  )}
                </TableBody>
              </Table>
            </div>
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
