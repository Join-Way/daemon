import { useQuery } from "@tanstack/react-query";
import { useMemo, useState } from "react";
import { api, type InventoryEvent, UnauthorizedError } from "@/api/client";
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

const retry = (count: number, err: Error) => !(err instanceof UnauthorizedError) && count < 3;
/** Rows shown before "Show all": a host has hundreds to thousands of packages. */
const PAGE = 100;

const ACTION_VARIANT: Record<InventoryEvent["action"], "secondary" | "outline" | "destructive"> = {
  added: "secondary",
  changed: "outline",
  removed: "destructive",
};

function versionChange(e: InventoryEvent) {
  if (e.action === "added") return e.new_version;
  if (e.action === "removed") return e.old_version;
  return `${e.old_version} → ${e.new_version}`;
}

/** Installed packages with search, and what changed between inventories. */
export function PackagesCard({ token, id, now }: { token: string; id: string; now: number }) {
  const [view, setView] = useState<"installed" | "history">("installed");
  const [query, setQuery] = useState("");
  const [all, setAll] = useState(false);
  const packages = useQuery({
    queryKey: ["packages", token, id],
    queryFn: ({ signal }) => api.agentPackages(token, id, signal),
    refetchInterval: 60_000,
    retry,
  });
  const events = useQuery({
    queryKey: ["inventory-events", token, id],
    queryFn: ({ signal }) => api.agentEvents(token, id, signal),
    refetchInterval: 60_000,
    retry,
    enabled: view === "history",
  });

  const q = query.trim().toLowerCase();
  const list = packages.data?.packages ?? [];
  const matched = useMemo(
    () => (q ? list.filter((p) => p.name.toLowerCase().includes(q)) : list),
    [list, q],
  );
  const shown = all ? matched : matched.slice(0, PAGE);
  const eventList = (events.data?.events ?? []).filter(
    (e) => !q || e.name.toLowerCase().includes(q),
  );

  return (
    <Card>
      <CardHeader>
        <CardTitle>Packages</CardTitle>
        <CardDescription>
          {packages.data?.updated_at
            ? `${list.length} installed · inventory from ${formatAgo(packages.data.updated_at, now)}`
            : "No inventory yet."}
        </CardDescription>
      </CardHeader>
      <CardContent className="flex flex-col gap-4">
        <div className="flex flex-wrap items-center gap-2">
          <Button
            size="sm"
            variant={view === "installed" ? "default" : "outline"}
            onClick={() => setView("installed")}
          >
            Installed
          </Button>
          <Button
            size="sm"
            variant={view === "history" ? "default" : "outline"}
            onClick={() => setView("history")}
          >
            Changes
          </Button>
          <Input
            className="ml-auto h-8 w-56"
            placeholder="Search packages"
            aria-label="Search packages"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
          />
        </div>
        {view === "installed" ? (
          <>
            <div className="rounded-lg border">
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>Package</TableHead>
                    <TableHead>Version</TableHead>
                    <TableHead>Arch</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {shown.map((p) => (
                    <TableRow key={`${p.name}/${p.arch ?? ""}/${p.version}`}>
                      <TableCell className="font-medium">{p.name}</TableCell>
                      <TableCell className="font-mono text-xs">{p.version}</TableCell>
                      <TableCell className="text-muted-foreground text-xs">
                        {p.arch || "—"}
                      </TableCell>
                    </TableRow>
                  ))}
                  {shown.length === 0 && (
                    <TableRow>
                      <TableCell colSpan={3} className="text-muted-foreground text-center">
                        {list.length ? "No package matches." : "No packages reported."}
                      </TableCell>
                    </TableRow>
                  )}
                </TableBody>
              </Table>
            </div>
            {matched.length > shown.length && (
              <Button variant="outline" size="sm" className="w-fit" onClick={() => setAll(true)}>
                Show all {matched.length}
              </Button>
            )}
          </>
        ) : (
          <div className="rounded-lg border">
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>When</TableHead>
                  <TableHead>Package</TableHead>
                  <TableHead>Change</TableHead>
                  <TableHead>Version</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {eventList.map((e) => (
                  <TableRow key={`${e.occurred_at}/${e.name}/${e.arch}/${e.action}`}>
                    <TableCell className="text-muted-foreground text-xs" title={e.occurred_at}>
                      {formatAgo(e.occurred_at, now)}
                    </TableCell>
                    <TableCell className="font-medium">{e.name}</TableCell>
                    <TableCell>
                      <Badge variant={ACTION_VARIANT[e.action]}>{e.action}</Badge>
                    </TableCell>
                    <TableCell className="font-mono text-xs">{versionChange(e)}</TableCell>
                  </TableRow>
                ))}
                {eventList.length === 0 && (
                  <TableRow>
                    <TableCell colSpan={4} className="text-muted-foreground text-center">
                      {events.isPending
                        ? "Loading…"
                        : "No changes recorded. The first inventory is the baseline; later installs, upgrades and removals show up here."}
                    </TableCell>
                  </TableRow>
                )}
              </TableBody>
            </Table>
          </div>
        )}
      </CardContent>
    </Card>
  );
}
