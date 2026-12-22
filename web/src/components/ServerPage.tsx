import { useQuery } from "@tanstack/react-query";
import type { AgentSummary, UpdateStatus } from "@/api/client";
import { api, UnauthorizedError } from "@/api/client";
import { SeverityChip } from "@/components/SeverityChip";
import { Stat, Stats } from "@/components/StatsStrip";
import { StatusChip } from "@/components/StatusChip";
import { STALE_METADATA_DAYS, UpdatesCard } from "@/components/UpdatesCard";
import type { Severity } from "@/lib/attention";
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
import { PortsCard } from "./PortsCard";
import { VulnerabilitiesCard } from "./VulnerabilitiesCard";

const REFRESH_MS = 10_000;
const retry = (count: number, err: Error) => !(err instanceof UnauthorizedError) && count < 3;

function Tiles({ agent }: { agent: AgentSummary }) {
  const m = agent.last_metrics;
  if (!m) {
    return <p className="text-muted-foreground text-sm">No metrics yet.</p>;
  }
  const mem = usedPercent(m.mem_total_bytes, m.mem_available_bytes);
  const disk = usedPercent(m.disk_total_bytes, m.disk_free_bytes);
  return (
    <Stats className="grid-cols-2 md:grid-cols-4">
      <Stat
        label="Load (1 min)"
        value={m.load1.toFixed(2)}
        hint={`${m.cpu_count} CPUs`}
        valueClass={levelClass[loadLevel(m.load1, m.cpu_count)]}
      />
      <Stat
        label="Memory used"
        value={formatPercent(mem)}
        hint={`of ${formatBytes(m.mem_total_bytes)}`}
        valueClass={levelClass[usageLevel(mem)]}
      />
      <Stat
        label="Disk used"
        value={formatPercent(disk)}
        hint={`${formatBytes(m.disk_free_bytes)} free of ${formatBytes(m.disk_total_bytes)}`}
        valueClass={levelClass[usageLevel(disk)]}
      />
      <Stat label="Uptime" value={formatUptime(m.uptime_seconds)} />
    </Stats>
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
  const notices: { key: string; severity: Severity; text: string }[] = [];
  if (agent.status === "offline") {
    notices.push({
      key: "offline",
      severity: "critical",
      text: `The agent is not reporting. Last heartbeat ${formatAgo(agent.last_seen_at, now)}; everything below is as of then.`,
    });
  }
  if (status.reboot_required) {
    const reasons = status.reboot_reasons.length ? `: ${status.reboot_reasons.join(", ")}` : "";
    notices.push({
      key: "reboot",
      severity: "warning",
      text: `Reboot required${status.reboot_required_since ? ` since ${formatAgo(status.reboot_required_since, now)}` : ""}${reasons}. Updates already installed are not in effect until then.`,
    });
  }
  if (status.error) {
    notices.push({
      key: "error",
      severity: "warning",
      text: `The last update check failed: ${status.error}${status.listed_at ? `. The list below is from ${formatAgo(status.listed_at, now)}.` : "."}`,
    });
  }
  const age = daysUntil(status.metadata_refreshed_at, now);
  if (age !== null && -age > STALE_METADATA_DAYS) {
    notices.push({
      key: "stale",
      severity: "warning",
      text: `The package lists were last refreshed ${formatAgo(status.metadata_refreshed_at, now)}, so newer updates are missing here. Enable the host's own refresh (apt-daily, unattended-upgrades or dnf-makecache).`,
    });
  }
  if (notices.length === 0) return null;
  return (
    <ul className="divide-y rounded-xl border bg-card text-sm" role="status">
      {notices.map((n) => (
        <li key={n.key} className="flex flex-wrap items-start gap-x-3 gap-y-1.5 px-4 py-3">
          <SeverityChip severity={n.severity} />
          <p className="min-w-0 flex-1 basis-64 wrap-anywhere">{n.text}</p>
        </li>
      ))}
    </ul>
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
        <a className="w-fit text-sm text-muted-foreground hover:underline" href="#servers">
          ← All servers
        </a>
        <div className="flex flex-wrap items-center gap-3">
          <h1 className="text-2xl font-semibold tracking-tight wrap-anywhere">{agent.hostname}</h1>
          <StatusChip tone={online ? "ok" : "crit"} label={agent.status} />
        </div>
        <p className="text-sm text-muted-foreground">
          {agent.os || "unknown OS"}
          <span className="font-mono text-xs wrap-anywhere">
            {[agent.kernel, agent.arch, `agent ${agent.agent_version}`]
              .filter(Boolean)
              .map((part) => ` · ${part}`)
              .join("")}
          </span>
        </p>
      </div>
      <Notices agent={agent} status={updates} now={now} />
      <Tiles agent={agent} />
      <MetricsCard token={token} id={agent.id} cpus={agent.last_metrics?.cpu_count ?? 0} />
      <UpdatesCard status={updates} now={now} />
      <VulnerabilitiesCard token={token} id={agent.id} now={now} />
      <PortsCard token={token} id={agent.id} capabilities={agent.capabilities} now={now} />
      <PackagesCard token={token} id={agent.id} now={now} />
      <Capabilities agent={agent} />
    </div>
  );
}
