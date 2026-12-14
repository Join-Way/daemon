import type { AlertOut } from "@/api/client";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import { formatAgo } from "@/lib/format";
import { SeverityChip } from "./SeverityChip";

const KIND_LABEL: Record<AlertOut["kind"], string> = {
  agent_offline: "Server offline",
  site_down: "Site down",
  cert_expiring: "Certificate expiring",
  domain_expiring: "Domain expiring",
  security_updates: "Security updates pending",
  reboot_required: "Reboot required",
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
    case "agent_offline":
      return null;
  }
}

export function AlertsPanel({
  alerts,
  telegramEnabled,
  now,
}: {
  alerts: AlertOut[];
  telegramEnabled: boolean;
  now: number;
}) {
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
      {alerts.length === 0 ? (
        <div className="rounded-xl border border-dashed p-10 text-center text-sm text-muted-foreground">
          No open alerts. All servers and sites look fine.
        </div>
      ) : (
        <section aria-label="Open alerts" className="overflow-hidden rounded-xl border bg-card">
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>Severity</TableHead>
                <TableHead>Alert</TableHead>
                <TableHead>Details</TableHead>
                <TableHead className="text-right">Since</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {alerts.map((a) => (
                <TableRow key={a.id}>
                  <TableCell>
                    <SeverityChip severity={a.severity} />
                  </TableCell>
                  <TableCell>
                    <div className="text-[15px] font-semibold">{a.subject}</div>
                    <div className="mt-0.5 text-xs text-muted-foreground">{KIND_LABEL[a.kind]}</div>
                  </TableCell>
                  <TableCell className="min-w-64 font-mono text-xs wrap-anywhere whitespace-normal text-muted-foreground">
                    {detailLine(a) ?? "—"}
                  </TableCell>
                  <TableCell className="text-right font-mono text-xs text-muted-foreground">
                    {formatAgo(a.opened_at, now)}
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
