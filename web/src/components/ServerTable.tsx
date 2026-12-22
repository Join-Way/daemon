import { CircleCheck, CircleX, Search, TriangleAlert } from "lucide-react";
import { useState } from "react";
import type { AgentSummary, SparklineList } from "@/api/client";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import { age } from "@/lib/attention";
import {
  formatAgo,
  formatBytes,
  formatPercent,
  loadLevel,
  usageLevel,
  usedPercent,
} from "@/lib/format";
import { serverHref } from "@/lib/route";
import { fleetCounts, KEV_NOT_LOADED, NO_COUNTS_REASON } from "@/lib/vulnerabilities";
import { ExploitedBadge } from "./ExploitedBadge";
import { levelClass } from "./levels";
import { Sparkline } from "./MetricChart";

const FILTERS = ["all", "attention", "offline"] as const;
type Filter = (typeof FILTERS)[number];
const FILTER_LABEL: Record<Filter, string> = {
  all: "All",
  attention: "Needs attention",
  offline: "Offline",
};

const BAR = { ok: "bg-series", warn: "bg-warn", crit: "bg-crit" };
const dash = <span className="font-mono text-muted-foreground">—</span>;

/** Status as a shape and a word, so it never rests on colour. */
function StatusIcon({ offline, attention }: { offline: boolean; attention: boolean }) {
  const [Icon, color, label] = offline
    ? [CircleX, "text-crit", "offline"]
    : attention
      ? [TriangleAlert, "text-warn", "online, needs attention"]
      : [CircleCheck, "text-ok", "online"];
  return (
    <span title={label}>
      <Icon aria-hidden className={`size-4 shrink-0 ${color}`} />
      <span className="sr-only">{label}</span>
    </span>
  );
}

/** A share of memory or disk: the number and a 4 px bar. */
function Usage({ total, free }: { total: number; free: number }) {
  const percent = usedPercent(total, free);
  if (percent === null) return dash;
  const level = usageLevel(percent);
  return (
    <div className="flex w-20 flex-col gap-1.5" title={`${formatBytes(total)} total`}>
      <span className={`font-mono tabular-nums ${levelClass[level]}`}>
        {formatPercent(percent)}
      </span>
      <span aria-hidden className="block h-1 overflow-hidden rounded-full bg-track">
        <span className={`block h-1 ${BAR[level]}`} style={{ width: `${percent}%` }} />
      </span>
    </div>
  );
}

function Load({
  agent,
  sparklines,
  now,
}: {
  agent: AgentSummary;
  sparklines: SparklineList | undefined;
  now: number;
}) {
  const m = agent.last_metrics;
  if (agent.status === "offline") {
    return (
      <span className="font-mono text-muted-foreground">
        no data {age(agent.last_seen_at, now)}
      </span>
    );
  }
  if (!m) return dash;
  const history = sparklines?.agents.find((s) => s.agent_id === agent.id)?.points ?? [];
  return (
    <div className="flex items-center gap-2.5">
      {sparklines && history.length > 0 ? (
        <Sparkline
          points={history.map((p) => ({ t: Date.parse(p.t), v: p.load1_avg }))}
          from={Date.parse(sparklines.from)}
          to={Date.parse(sparklines.to)}
          stepSeconds={sparklines.step_seconds}
          floor={m.cpu_count || 1}
          label={`Load of ${agent.hostname} over 24 hours`}
        />
      ) : (
        <span className="w-24" />
      )}
      <span
        className={`font-mono tabular-nums ${levelClass[loadLevel(m.load1, m.cpu_count)]}`}
        title={`${m.cpu_count} CPUs`}
      >
        {m.load1.toFixed(2)}
      </span>
    </div>
  );
}

/** Pending updates in one cell: the count, then what needs attention. */
function Updates({ agent, now }: { agent: AgentSummary; now: number }) {
  if (agent.update_count === null) return dash;
  const security = agent.security_update_count;
  const major = agent.major_update_count ?? 0;
  const since = age(agent.reboot_required_since, now);
  return (
    <div className="flex min-w-40 flex-wrap items-center gap-1.5 whitespace-normal">
      {agent.update_count === 0 ? (
        <span className="text-xs font-medium text-ok-text">Up to date</span>
      ) : (
        <span className="font-mono tabular-nums">{agent.update_count}</span>
      )}
      {security !== null && security > 0 && (
        <Badge variant="destructive">{security} security</Badge>
      )}
      {security === null && <Badge variant="outline">security unknown</Badge>}
      {major > 0 && (
        <Badge variant="outline" title="Updates that change the major version">
          {major} major
        </Badge>
      )}
      {agent.reboot_required && (
        <Badge variant="warn" title="The host waits for a reboot">
          reboot{since ? ` ${since}` : ""}
        </Badge>
      )}
    </div>
  );
}

/** Only what is urgent; the server page has every finding. */
function Vulnerabilities({ agent }: { agent: AgentSummary }) {
  const summary = agent.vulnerabilities;
  const counts = fleetCounts(summary);
  if (summary.status !== "ok" || !counts) {
    const reason = summary.status === "ok" ? "" : NO_COUNTS_REASON[summary.status];
    return (
      <span title={reason}>
        <span aria-hidden>{dash}</span>
        <span className="sr-only">{reason}</span>
      </span>
    );
  }
  const quiet = counts.exploited === 0 && counts.critical === 0;
  // "none critical" must not read as "none exploited" without the catalog.
  const unknown = !summary.kev_loaded && summary.total > 0;
  if (quiet && !unknown) {
    return <span className="text-xs text-muted-foreground">none critical</span>;
  }
  return (
    <div className="flex flex-col items-start gap-1">
      {counts.exploited > 0 && <ExploitedBadge count={counts.exploited} />}
      {counts.critical > 0 && <Badge variant="destructive">{counts.critical} critical</Badge>}
      {quiet && <span className="text-xs text-muted-foreground">none critical</span>}
      {unknown && (
        <span className="text-xs text-warn-text" title={KEV_NOT_LOADED}>
          exploited: unknown
        </span>
      )}
    </div>
  );
}

function Row({
  agent,
  sparklines,
  attention,
  now,
  onRemove,
}: {
  agent: AgentSummary;
  sparklines: SparklineList | undefined;
  attention: boolean;
  now: number;
  onRemove: (agent: AgentSummary) => void;
}) {
  const offline = agent.status === "offline";
  const m = offline ? null : agent.last_metrics;
  return (
    <TableRow>
      <TableCell>
        <div className="flex items-center gap-3">
          <StatusIcon offline={offline} attention={attention} />
          <div>
            <a
              className="rounded-sm text-[15px] font-semibold hover:underline"
              href={serverHref(agent.id)}
            >
              {agent.hostname}
            </a>
            <div className="mt-0.5 text-xs text-muted-foreground">
              {offline && <span className="text-crit-text">offline · </span>}
              {agent.os || "unknown OS"} · {agent.arch}
            </div>
          </div>
        </div>
      </TableCell>
      <TableCell>
        <Load agent={agent} sparklines={sparklines} now={now} />
      </TableCell>
      <TableCell>
        {m ? <Usage total={m.mem_total_bytes} free={m.mem_available_bytes} /> : dash}
      </TableCell>
      <TableCell>
        {m ? <Usage total={m.disk_total_bytes} free={m.disk_free_bytes} /> : dash}
      </TableCell>
      <TableCell>
        <Updates agent={agent} now={now} />
      </TableCell>
      <TableCell className="hidden lg:table-cell">
        <Vulnerabilities agent={agent} />
      </TableCell>
      <TableCell className="text-right">
        <div className="flex flex-col items-end gap-1">
          <span
            className={`font-mono text-xs ${offline ? "text-crit-text" : "text-muted-foreground"}`}
            title={`agent ${agent.agent_version}`}
          >
            {formatAgo(agent.last_seen_at, now)}
          </span>
          {offline && (
            <Button variant="ghost" size="xs" onClick={() => onRemove(agent)}>
              Remove<span className="sr-only"> {agent.hostname}</span>
            </Button>
          )}
        </div>
      </TableCell>
    </TableRow>
  );
}

export function ServerTable({
  agents,
  sparklines,
  attentionIds,
  now,
  onRemove,
}: {
  agents: AgentSummary[];
  sparklines: SparklineList | undefined;
  /** Servers named by an item of the attention list. */
  attentionIds: ReadonlySet<string>;
  now: number;
  onRemove: (agent: AgentSummary) => void;
}) {
  const [filter, setFilter] = useState<Filter>("all");
  const [query, setQuery] = useState("");

  if (agents.length === 0) {
    return (
      <div className="rounded-xl border border-dashed p-10 text-center text-sm text-muted-foreground">
        No servers yet. Install the agent on a server with your enrollment token, or run{" "}
        <code className="rounded bg-muted px-1 py-0.5">daemon-agent -once</code> to test an install.
      </div>
    );
  }

  const inFilter: Record<Filter, (a: AgentSummary) => boolean> = {
    all: () => true,
    attention: (a) => attentionIds.has(a.id),
    offline: (a) => a.status === "offline",
  };
  const q = query.trim().toLowerCase();
  const shown = agents.filter(
    (a) => inFilter[filter](a) && (!q || `${a.hostname} ${a.os}`.toLowerCase().includes(q)),
  );

  return (
    <section aria-label="Fleet" className="overflow-hidden rounded-xl border bg-card">
      <div className="flex flex-wrap items-center justify-between gap-3 border-b px-4 py-3">
        <fieldset className="flex flex-wrap gap-1.5" aria-label="Show servers">
          {FILTERS.map((f) => (
            <button
              key={f}
              type="button"
              aria-pressed={filter === f}
              onClick={() => setFilter(f)}
              className="rounded-md bg-muted px-2.5 py-1.5 text-[13px] font-medium aria-pressed:bg-foreground aria-pressed:text-background"
            >
              {FILTER_LABEL[f]}{" "}
              <span className="font-mono tabular-nums">{agents.filter(inFilter[f]).length}</span>
            </button>
          ))}
        </fieldset>
        <div className="relative w-full sm:w-64">
          <Search
            aria-hidden
            className="pointer-events-none absolute top-1/2 left-2.5 size-3.5 -translate-y-1/2 text-muted-foreground"
          />
          <Input
            type="search"
            className="pl-8"
            aria-label="Search servers"
            placeholder="Search servers"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
          />
        </div>
      </div>
      <Table>
        <TableHeader>
          <TableRow>
            <TableHead>Server</TableHead>
            <TableHead>Load · 24h</TableHead>
            <TableHead>Memory</TableHead>
            <TableHead>Disk</TableHead>
            <TableHead>Updates</TableHead>
            <TableHead className="hidden lg:table-cell" title="Known vulnerabilities">
              CVEs
            </TableHead>
            <TableHead className="text-right">Seen</TableHead>
          </TableRow>
        </TableHeader>
        <TableBody>
          {shown.map((a) => (
            <Row
              key={a.id}
              agent={a}
              sparklines={sparklines}
              attention={attentionIds.has(a.id)}
              now={now}
              onRemove={onRemove}
            />
          ))}
          {shown.length === 0 && (
            <TableRow>
              <TableCell colSpan={7} className="text-center text-muted-foreground">
                No server matches.
              </TableCell>
            </TableRow>
          )}
        </TableBody>
      </Table>
    </section>
  );
}
