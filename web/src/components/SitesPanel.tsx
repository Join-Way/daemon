import { useMutation, useQueryClient } from "@tanstack/react-query";
import { type FormEvent, useState } from "react";
import { api, type CheckOut } from "@/api/client";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import { daysUntil, expiryLevel, formatAgo } from "@/lib/format";
import { levelClass } from "./levels";

function StatusBadge({ check }: { check: CheckOut }) {
  const variants = {
    up: { variant: "secondary", dot: "bg-emerald-500", label: "up" },
    down: { variant: "destructive", dot: "bg-destructive", label: "down" },
    pending: { variant: "outline", dot: "bg-muted-foreground", label: "pending" },
  } as const;
  const v = variants[check.status];
  return (
    <Badge variant={v.variant} className="gap-1.5">
      <span aria-hidden className={`size-1.5 rounded-full ${v.dot}`} />
      {v.label}
    </Badge>
  );
}

function Expiry({
  iso,
  error,
  warn,
  crit,
  now,
}: {
  iso: string | null;
  error: string | null;
  warn: number;
  crit: number;
  now: number;
}) {
  const days = daysUntil(iso, now);
  if (days === null) {
    return (
      <span className="text-muted-foreground" title={error ?? undefined}>
        {error ? "unknown" : "—"}
      </span>
    );
  }
  return (
    <span
      className={levelClass[expiryLevel(days, warn, crit)]}
      title={iso ? new Date(iso).toUTCString() : undefined}
    >
      {days < 0 ? "expired" : `${days} d`}
    </span>
  );
}

function AddSiteForm({ token }: { token: string }) {
  const queryClient = useQueryClient();
  const [name, setName] = useState("");
  const [url, setUrl] = useState("");
  const create = useMutation({
    mutationFn: () =>
      api.createCheck(token, { name: name.trim(), url: url.trim(), interval_seconds: 60 }),
    onSuccess: () => {
      setName("");
      setUrl("");
      void queryClient.invalidateQueries({ queryKey: ["checks"] });
    },
  });

  function submit(event: FormEvent) {
    event.preventDefault();
    if (name.trim() && url.trim()) create.mutate();
  }

  return (
    <form onSubmit={submit} className="flex flex-wrap items-end gap-3">
      <div className="flex flex-col gap-1.5">
        <Label htmlFor="site-name">Name</Label>
        <Input
          id="site-name"
          className="w-48"
          placeholder="Client shop"
          value={name}
          onChange={(e) => setName(e.target.value)}
        />
      </div>
      <div className="flex min-w-64 flex-1 flex-col gap-1.5">
        <Label htmlFor="site-url">URL</Label>
        <Input
          id="site-url"
          type="url"
          placeholder="https://shop.example.com/health"
          value={url}
          onChange={(e) => setUrl(e.target.value)}
        />
      </div>
      <Button type="submit" disabled={create.isPending || !name.trim() || !url.trim()}>
        {create.isPending ? "Adding…" : "Add site"}
      </Button>
      {create.isError && (
        <p role="alert" className="text-destructive w-full text-sm">
          {create.error.message}
        </p>
      )}
    </form>
  );
}

export function SitesPanel({
  token,
  checks,
  now,
}: {
  token: string;
  checks: CheckOut[];
  now: number;
}) {
  const queryClient = useQueryClient();
  const remove = useMutation({
    mutationFn: (id: string) => api.deleteCheck(token, id),
    onSuccess: () => void queryClient.invalidateQueries({ queryKey: ["checks"] }),
  });

  return (
    <div className="flex flex-col gap-4">
      <AddSiteForm token={token} />
      {checks.length === 0 ? (
        <div className="text-muted-foreground rounded-lg border border-dashed p-10 text-center text-sm">
          No sites yet. Add a URL above: daemon checks it every minute, watches its TLS certificate
          and the domain's expiry date.
        </div>
      ) : (
        <div className="rounded-lg border">
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>Status</TableHead>
                <TableHead>Site</TableHead>
                <TableHead className="text-right">Response</TableHead>
                <TableHead className="text-right">Uptime 24h</TableHead>
                <TableHead className="text-right">Certificate</TableHead>
                <TableHead className="text-right">Domain</TableHead>
                <TableHead>Checked</TableHead>
                <TableHead />
              </TableRow>
            </TableHeader>
            <TableBody>
              {checks.map((c) => (
                <TableRow key={c.id}>
                  <TableCell>
                    <StatusBadge check={c} />
                  </TableCell>
                  <TableCell className="max-w-80">
                    <div className="font-medium">{c.name}</div>
                    <a
                      href={c.url}
                      target="_blank"
                      rel="noreferrer noopener"
                      className="text-muted-foreground block truncate text-xs hover:underline"
                    >
                      {c.url}
                    </a>
                    {c.last_error && (
                      <div className="text-destructive truncate text-xs" title={c.last_error}>
                        {c.last_error}
                      </div>
                    )}
                  </TableCell>
                  <TableCell className="text-right tabular-nums">
                    {c.last_http_status ?? "—"}
                    {c.last_latency_ms !== null && (
                      <span className="text-muted-foreground text-xs">
                        {" "}
                        · {c.last_latency_ms} ms
                      </span>
                    )}
                  </TableCell>
                  <TableCell className="text-right tabular-nums">
                    {c.uptime_24h === null || c.uptime_24h === undefined
                      ? "—"
                      : `${c.uptime_24h.toFixed(c.uptime_24h === 100 ? 0 : 2)}%`}
                  </TableCell>
                  <TableCell className="text-right tabular-nums">
                    <Expiry
                      iso={c.cert_expires_at}
                      error={c.url.startsWith("https://") ? c.cert_error : null}
                      warn={14}
                      crit={3}
                      now={now}
                    />
                  </TableCell>
                  <TableCell className="text-right tabular-nums">
                    <Expiry
                      iso={c.domain_expires_at}
                      error={c.domain_error}
                      warn={30}
                      crit={7}
                      now={now}
                    />
                  </TableCell>
                  <TableCell className="text-muted-foreground text-xs">
                    {formatAgo(c.last_checked_at, now)}
                  </TableCell>
                  <TableCell className="text-right">
                    <Button
                      variant="ghost"
                      size="sm"
                      disabled={remove.isPending}
                      onClick={() => {
                        if (window.confirm(`Stop checking ${c.name}?`)) remove.mutate(c.id);
                      }}
                    >
                      Remove
                    </Button>
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </div>
      )}
    </div>
  );
}
