import type { ReactNode } from "react";
import type { AgentSummary, CheckOut, SparklineList } from "@/api/client";
import { age } from "@/lib/attention";
import { daysUntil } from "@/lib/format";
import { Sparkline } from "./MetricChart";

const timeFmt = new Intl.DateTimeFormat(undefined, { hour: "2-digit", minute: "2-digit" });

/** A row of headline numbers that shares one hairline grid. */
export function Stats({ className, children }: { className: string; children: ReactNode }) {
  return (
    <div className={`grid gap-px overflow-hidden rounded-xl border bg-border ${className}`}>
      {children}
    </div>
  );
}

export function Stat({
  label,
  value,
  hint,
  valueClass = "",
  className = "",
}: {
  label: string;
  value: ReactNode;
  hint?: ReactNode;
  valueClass?: string;
  className?: string;
}) {
  return (
    <div className={`flex flex-col gap-2.5 bg-card px-5 py-4 ${className}`}>
      <span className="text-xs text-muted-foreground">{label}</span>
      <span className={`font-mono text-3xl leading-none font-semibold tabular-nums ${valueClass}`}>
        {value}
      </span>
      {hint && <span className="text-xs text-muted-foreground">{hint}</span>}
    </div>
  );
}

function Of({ part, whole }: { part: number; whole: number }) {
  return (
    <>
      {part}
      <span className="text-muted-foreground">/{whole}</span>
    </>
  );
}

function Online({ agents, now }: { agents: AgentSummary[]; now: number }) {
  const offline = agents.filter((a) => a.status === "offline");
  const [first] = offline;
  let hint: ReactNode = agents.length === 0 ? "no servers yet" : "all reporting";
  if (first) {
    hint = (
      <span className="text-crit-text">
        {offline.length === 1
          ? `${first.hostname} offline ${age(first.last_seen_at, now) ?? ""}`
          : `${offline.length} offline`}
      </span>
    );
  }
  return (
    <Stat
      label="Servers online"
      value={<Of part={agents.length - offline.length} whole={agents.length} />}
      hint={hint}
    />
  );
}

function Security({ agents, now }: { agents: AgentSummary[]; now: number }) {
  const affected = agents.filter((a) => (a.security_update_count ?? 0) > 0);
  const total = affected.reduce((sum, a) => sum + (a.security_update_count ?? 0), 0);
  // Updates listed but not classified (apk): their number is not zero.
  const unknown = agents.filter(
    (a) => a.security_update_count === null && (a.update_count ?? 0) > 0,
  ).length;
  const oldest = affected
    .map((a) => a.oldest_security_update_at)
    .filter((t) => t !== null)
    .sort((a, b) => Date.parse(a) - Date.parse(b))[0];
  const parts = [
    affected.length > 0
      ? `on ${affected.length} ${affected.length === 1 ? "server" : "servers"}`
      : "none pending",
    oldest ? `oldest ${age(oldest, now)}` : null,
    unknown > 0 ? `unknown on ${unknown}` : null,
  ];
  return (
    <Stat
      label="Security updates"
      value={total}
      valueClass={total > 0 ? "text-warn-text" : ""}
      hint={parts.filter(Boolean).join(" · ")}
    />
  );
}

function Reboots({ agents }: { agents: AgentSummary[] }) {
  const waiting = agents.filter((a) => a.reboot_required);
  const [first] = waiting;
  return (
    <Stat
      label="Reboot required"
      value={waiting.length}
      valueClass={waiting.length > 0 ? "text-warn-text" : ""}
      hint={
        first
          ? `${first.hostname}${waiting.length > 1 ? ` and ${waiting.length - 1} more` : ""}`
          : "no server waits"
      }
    />
  );
}

/** The soonest certificate or domain expiry across all sites. */
function nextExpiry(checks: CheckOut[], now: number): string {
  const dates = checks
    .flatMap((c) => [
      { what: "cert", days: daysUntil(c.cert_expires_at, now) },
      { what: "domain", days: daysUntil(c.domain_expires_at, now) },
    ])
    .filter((d): d is { what: string; days: number } => d.days !== null)
    .sort((a, b) => a.days - b.days);
  const [next] = dates;
  if (!next) return checks.length === 0 ? "no sites yet" : "no expiry dates yet";
  return next.days < 0
    ? `a ${next.what} has expired`
    : `next ${next.what} expires in ${next.days}d`;
}

function Sites({ checks, now }: { checks: CheckOut[]; now: number }) {
  const up = checks.filter((c) => c.status === "up").length;
  const down = checks.some((c) => c.status === "down");
  return (
    <Stat
      label="Sites up"
      value={<Of part={up} whole={checks.length} />}
      valueClass={down ? "text-crit-text" : ""}
      hint={nextExpiry(checks, now)}
    />
  );
}

/** Load averaged over the agents that reported in each slot. */
export function fleetLoad(list: SparklineList | undefined): { t: number; v: number }[] {
  const slots = new Map<number, number[]>();
  for (const agent of list?.agents ?? []) {
    for (const p of agent.points) {
      const t = Date.parse(p.t);
      slots.set(t, [...(slots.get(t) ?? []), p.load1_avg]);
    }
  }
  return [...slots]
    .sort(([a], [b]) => a - b)
    .map(([t, loads]) => ({ t, v: loads.reduce((sum, v) => sum + v, 0) / loads.length }));
}

function FleetLoad({ sparklines }: { sparklines: SparklineList | undefined }) {
  const points = fleetLoad(sparklines);
  const peak = [...points].sort((a, b) => b.v - a.v)[0];
  const hint = peak ? `peak ${peak.v.toFixed(2)} at ${timeFmt.format(peak.t)}` : "no history yet";
  return (
    <div className="col-span-2 flex flex-col gap-2.5 bg-card px-5 py-4 lg:col-span-1">
      <span className="text-xs text-muted-foreground">Fleet load, 24h</span>
      {sparklines && points.length > 0 ? (
        <Sparkline
          points={points}
          from={Date.parse(sparklines.from)}
          to={Date.parse(sparklines.to)}
          stepSeconds={sparklines.step_seconds}
          floor={1}
          label={`Average load over 24 hours, ${hint}`}
          className="h-8 w-full"
        />
      ) : (
        <div className="h-8" />
      )}
      <span className="text-xs text-muted-foreground">{hint}</span>
    </div>
  );
}

export function StatsStrip({
  agents,
  checks,
  sparklines,
  now,
}: {
  agents: AgentSummary[];
  checks: CheckOut[];
  sparklines: SparklineList | undefined;
  now: number;
}) {
  return (
    <Stats className="grid-cols-2 lg:grid-cols-5">
      <Online agents={agents} now={now} />
      <Security agents={agents} now={now} />
      <Reboots agents={agents} />
      <Sites checks={checks} now={now} />
      <FleetLoad sparklines={sparklines} />
    </Stats>
  );
}
