import { useQuery } from "@tanstack/react-query";
import { useEffect, useState } from "react";
import { type AlertOut, api, UnauthorizedError } from "@/api/client";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import { formatAgo, formatBytes } from "@/lib/format";
import { Segmented } from "./Segmented";
import { SeverityChip } from "./SeverityChip";
import { StatusChip } from "./StatusChip";

const REFRESH_MS = 10_000;
const retry = (count: number, err: Error) => !(err instanceof UnauthorizedError) && count < 3;

type Scope = "open" | "all";

const KIND_LABEL: Record<AlertOut["kind"], string> = {
  agent_offline: "Server offline",
  site_down: "Site down",
  cert_expiring: "Certificate expiring",
  domain_expiring: "Domain expiring",
  security_updates: "Security updates pending",
  reboot_required: "Reboot required",
  disk_usage: "Disk almost full",
  exploited_vulnerabilities: "Exploited vulnerability",
  new_listening_ports: "New listening port",
};

function detailLine(alert: AlertOut): string | null {
  const d = alert.details as Record<string, unknown>;
  switch (alert.kind) {
    case "site_down":
      return [d.url, d.error].filter(Boolean).join(" · ") || null;
    case "cert_expiring":
    case "domain_expiring":
      return `${d.days_left} days left${d.url ? ` · ${d.url}` : ""}`;
    case "security_updates": {
      const names = Array.isArray(d.packages) ? d.packages.join(", ") : "";
      return `${d.count} packages${names ? ` · ${names}` : ""}`;
    }
    case "reboot_required":
      return Array.isArray(d.reasons) && d.reasons.length > 0 ? d.reasons.join(", ") : null;
    case "disk_usage": {
      if (typeof d.used_pct !== "number") return null;
      const total =
        typeof d.disk_total_bytes === "number" && d.disk_total_bytes > 0
          ? ` of ${formatBytes(d.disk_total_bytes)}`
          : "";
      return `${Math.round(d.used_pct)}% used${total}`;
    }
    case "exploited_vulnerabilities": {
      const cves = Array.isArray(d.cves) ? d.cves.join(", ") : "";
      return [`${d.package} ${d.installed_version}`, cves].filter(Boolean).join(" · ");
    }
    case "new_listening_ports": {
      const list = Array.isArray(d.ports) ? (d.ports as { protocol: string; port: number }[]) : [];
      const names = list.map((p) => `${p.protocol} ${p.port}`).join(", ");
      const more = typeof d.count === "number" ? d.count - list.length : 0;
      return more > 0 ? `${names} and ${more} more` : names;
    }
    case "agent_offline":
      return null;
  }
}

export function AlertsPanel({
  token,
  openAlerts,
  telegramEnabled,
  now,
  onUnauthorized,
}: {
  token: string;
  openAlerts: AlertOut[];
  telegramEnabled: boolean;
  now: number;
  onUnauthorized?: () => void;
}) {
  const [scope, setScope] = useState<Scope>("open");
  const allAlerts = useQuery({
    queryKey: ["alerts", token, "all"],
    queryFn: ({ signal }) => api.alerts(token, false, signal),
    enabled: scope === "all",
    refetchInterval: REFRESH_MS,
    retry,
  });

  useEffect(() => {
    if (allAlerts.error instanceof UnauthorizedError) onUnauthorized?.();
  }, [allAlerts.error, onUnauthorized]);

  const list = scope === "open" ? openAlerts : (allAlerts.data?.alerts ?? openAlerts);

  return (
    <div className="flex flex-col gap-4">
      {!telegramEnabled && (
        <div className="rounded-xl border bg-card px-4 py-3 text-sm text-muted-foreground">
          Telegram is not configured, so alerts are only shown here. Set{" "}
          <code className="wrap-anywhere">DAEMON_TELEGRAM_BOT_TOKEN</code> and{" "}
          <code className="wrap-anywhere">DAEMON_TELEGRAM_CHAT_ID</code> on the server to get them
          in your team chat.
        </div>
      )}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <Segmented
          label="Alert scope"
          value={scope}
          options={[
            { value: "open", label: "Open", count: openAlerts.length },
            { value: "all", label: "History" },
          ]}
          onChange={setScope}
        />
      </div>
      {scope === "all" && allAlerts.isPending ? (
        <p className="text-sm text-muted-foreground">Loading alert history…</p>
      ) : scope === "all" && allAlerts.isError ? (
        <p role="alert" className="text-destructive text-sm">
          Could not load alert history: {allAlerts.error.message}
        </p>
      ) : list.length === 0 ? (
        <div className="rounded-xl border border-dashed p-10 text-center text-sm text-muted-foreground">
          {scope === "open"
            ? "No open alerts. All servers and sites look fine."
            : "No alerts recorded yet."}
        </div>
      ) : (
        <section
          aria-label={scope === "open" ? "Open alerts" : "Alert history"}
          className="overflow-hidden rounded-xl border bg-card"
        >
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>State</TableHead>
                <TableHead>Alert</TableHead>
                <TableHead>Details</TableHead>
                <TableHead className="text-right">When</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {list.map((a) => (
                <TableRow key={a.id}>
                  <TableCell>
                    {a.resolved_at === null ? (
                      <SeverityChip severity={a.severity} />
                    ) : (
                      <StatusChip tone="ok" label="resolved" />
                    )}
                  </TableCell>
                  <TableCell>
                    <div className="text-[15px] font-semibold">{a.subject}</div>
                    <div className="mt-0.5 text-xs text-muted-foreground">{KIND_LABEL[a.kind]}</div>
                  </TableCell>
                  <TableCell className="min-w-64 font-mono text-xs wrap-anywhere whitespace-normal text-muted-foreground">
                    {detailLine(a) ?? "—"}
                  </TableCell>
                  <TableCell className="text-right font-mono text-xs text-muted-foreground">
                    <div title={new Date(a.opened_at).toUTCString()}>
                      {formatAgo(a.opened_at, now)}
                    </div>
                    {a.resolved_at !== null && (
                      <div
                        className="mt-0.5 text-[11px]"
                        title={new Date(a.resolved_at).toUTCString()}
                      >
                        resolved {formatAgo(a.resolved_at, now)}
                      </div>
                    )}
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </section>
      )}
    </div>
  );
}
