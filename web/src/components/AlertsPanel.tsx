import type { AlertOut } from "@/api/client";
import { Badge } from "@/components/ui/badge";
import { formatAgo } from "@/lib/format";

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
        <div className="bg-muted text-muted-foreground rounded-lg p-4 text-sm">
          Telegram is not configured, so alerts are only shown here. Set{" "}
          <code>DAEMON_TELEGRAM_BOT_TOKEN</code> and <code>DAEMON_TELEGRAM_CHAT_ID</code> on the
          server to get them in your team chat.
        </div>
      )}
      {alerts.length === 0 ? (
        <div className="text-muted-foreground rounded-lg border border-dashed p-10 text-center text-sm">
          No open alerts. All servers and sites look fine.
        </div>
      ) : (
        <ul className="divide-y rounded-lg border">
          {alerts.map((a) => {
            const detail = detailLine(a);
            return (
              <li key={a.id} className="flex items-start justify-between gap-4 p-4">
                <div className="flex flex-col gap-1">
                  <div className="flex items-center gap-2">
                    <Badge variant={a.severity === "critical" ? "destructive" : "outline"}>
                      {a.severity}
                    </Badge>
                    <span className="font-medium">{KIND_LABEL[a.kind]}</span>
                    <span>{a.subject}</span>
                  </div>
                  {detail && <span className="text-muted-foreground text-sm">{detail}</span>}
                </div>
                <span className="text-muted-foreground shrink-0 text-xs">
                  since {formatAgo(a.opened_at, now)}
                </span>
              </li>
            );
          })}
        </ul>
      )}
    </div>
  );
}
