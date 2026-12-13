import { useQuery } from "@tanstack/react-query";
import type { AgentSummary, UpdateStatus } from "@/api/client";
import { api, UnauthorizedError } from "@/api/client";
import { STALE_METADATA_DAYS, UpdatesCard } from "@/components/UpdatesCard";
import { Badge } from "@/components/ui/badge";
import { Card, CardContent } from "@/components/ui/card";
import {
  daysUntil,
  formatAgo,
  formatBytes,
  formatPercent,
  formatUptime,
  loadLevel,
  usageLevel,
  usedPercent,
} from "@/lib/format";
import { levelClass } from "./levels";
import { MetricsCard } from "./MetricsCard";
import { PackagesCard } from "./PackagesCard";

const REFRESH_MS = 10_000;
const retry = (count: number, err: Error) => !(err instanceof UnauthorizedError) && count < 3;

function Tile({
  label,
  value,
  hint,
  className,
}: {
  label: string;
  value: string;
  hint?: string;
  className?: string;
}) {
  return (
    <Card className="gap-1 py-4">
      <CardContent className="px-4">
        <div className="text-muted-foreground text-xs">{label}</div>
        <div className={`text-2xl font-semibold tabular-nums ${className ?? ""}`}>{value}</div>
        {hint && <div className="text-muted-foreground text-xs">{hint}</div>}
      </CardContent>
    </Card>
  );
}

function Tiles({ agent }: { agent: AgentSummary }) {
  const m = agent.last_metrics;
  if (!m) {
    return <p className="text-muted-foreground text-sm">No metrics yet.</p>;
  }
  const mem = usedPercent(m.mem_total_bytes, m.mem_available_bytes);
  const disk = usedPercent(m.disk_total_bytes, m.disk_free_bytes);
  return (
    <div className="grid grid-cols-2 gap-3 md:grid-cols-4">
      <Tile
        label="Load (1 min)"
        value={m.load1.toFixed(2)}
        hint={`${m.cpu_count} CPUs`}
        className={levelClass[loadLevel(m.load1, m.cpu_count)]}
      />
      <Tile
        label="Memory used"
        value={formatPercent(mem)}
        hint={`of ${formatBytes(m.mem_total_bytes)}`}
        className={levelClass[usageLevel(mem)]}
      />
      <Tile
        label="Disk used"
        value={formatPercent(disk)}
        hint={`${formatBytes(m.disk_free_bytes)} free of ${formatBytes(m.disk_total_bytes)}`}
        className={levelClass[usageLevel(disk)]}
      />
      <Tile label="Uptime" value={formatUptime(m.uptime_seconds)} />
    </div>
  );
}

const AUTH_LOGS_LABEL: Record<string, string> = {
  journald: "readable (journald)",
  "auth.log": "readable (/var/log/auth.log)",
  secure: "readable (/var/log/secure)",
  none: "not readable",
};

/** What the agent found it can read on this host, as it reported. */
function Capabilities({ agent }: { agent: AgentSummary }) {
  const authLogs = String(agent.capabilities.auth_logs ?? "none");
  return (
    <p className="text-muted-foreground text-xs">
      Login logs: {AUTH_LOGS_LABEL[authLogs] ?? authLogs}. Login monitoring is not part of Hangar
      yet; this shows whether the agent could read them with its current permissions.
    </p>
  );
}

/** Things that need someone's attention, most urgent first. */
function Notices({
  agent,
  status,
  now,
}: {
  agent: AgentSummary;
  status: UpdateStatus;
  now: number;
}) {
  const notices: { key: string; tone: "crit" | "warn"; text: string }[] = [];
  if (agent.status === "offline") {
    notices.push({
      key: "offline",
      tone: "crit",
      text: `The agent is not reporting. Last heartbeat ${formatAgo(agent.last_seen_at, now)}; everything below is as of then.`,
    });
  }
  if (status.reboot_required) {
    const reasons = status.reboot_reasons.length ? `: ${status.reboot_reasons.join(", ")}` : "";
    notices.push({
      key: "reboot",
      tone: "warn",
      text: `Reboot required${status.reboot_required_since ? ` since ${formatAgo(status.reboot_required_since, now)}` : ""}${reasons}. Updates already installed are not in effect until then.`,
    });
  }
  if (status.error) {
    notices.push({
      key: "error",
      tone: "warn",
      text: `The last update check failed: ${status.error}${status.listed_at ? `. The list below is from ${formatAgo(status.listed_at, now)}.` : "."}`,
    });
  }
  const age = daysUntil(status.metadata_refreshed_at, now);
  if (age !== null && -age > STALE_METADATA_DAYS) {
    notices.push({
      key: "stale",
      tone: "warn",
      text: `The package lists were last refreshed ${formatAgo(status.metadata_refreshed_at, now)}, so newer updates are missing here. Enable the host's own refresh (apt-daily, unattended-upgrades or dnf-makecache).`,
    });
  }
  if (notices.length === 0) return null;
  return (
    <div className="flex flex-col gap-2" role="status">
      {notices.map((n) => (
        <div
          key={n.key}
          className={`rounded-lg border p-3 text-sm ${
            n.tone === "crit"
              ? "border-destructive/40 bg-destructive/5"
              : "border-amber-500/40 bg-amber-500/5"
          }`}
        >
          {n.text}
        </div>
      ))}
    </div>
  );
}

export function ServerPage({ token, id, now }: { token: string; id: string; now: number }) {
  const detail = useQuery({
    queryKey: ["agent", token, id],
    queryFn: ({ signal }) => api.agent(token, id, signal),
    refetchInterval: REFRESH_MS,
    retry,
  });

  if (detail.isPending) return <p className="text-muted-foreground text-sm">Loading…</p>;
  if (detail.isError) {
    return (
      <p className="text-muted-foreground text-sm">
        {detail.error.message === "agent not found"
          ? "This server is not enrolled any more."
          : `Could not load this server: ${detail.error.message}`}{" "}
        <a className="underline" href="#servers">
          Back to all servers
        </a>
      </p>
    );
  }

  const { agent, updates } = detail.data;
  const online = agent.status === "online";
  return (
    <div className="flex flex-col gap-6">
      <div className="flex flex-col gap-1">
        <a className="text-muted-foreground w-fit text-sm hover:underline" href="#servers">
          ← All servers
        </a>
        <div className="flex flex-wrap items-center gap-3">
          <h2 className="text-2xl font-semibold tracking-tight">{agent.hostname}</h2>
          <Badge variant={online ? "secondary" : "destructive"}>
            {online ? "online" : "offline"}
          </Badge>
        </div>
        <p className="text-muted-foreground text-sm">
          {[agent.os || "unknown OS", agent.kernel, agent.arch, `agent ${agent.agent_version}`]
            .filter(Boolean)
            .join(" · ")}
        </p>
      </div>
      <Notices agent={agent} status={updates} now={now} />
      <Tiles agent={agent} />
      <MetricsCard token={token} id={agent.id} cpus={agent.last_metrics?.cpu_count ?? 0} />
      <UpdatesCard status={updates} now={now} />
      <PackagesCard token={token} id={agent.id} now={now} />
      <Capabilities agent={agent} />
    </div>
  );
}
