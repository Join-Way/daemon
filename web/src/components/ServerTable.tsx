import type { AgentSummary } from "@/api/client";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import {
  formatAgo,
  formatBytes,
  formatPercent,
  loadLevel,
  usageLevel,
  usedPercent,
} from "@/lib/format";
import { serverHref } from "@/lib/route";
import { levelClass } from "./levels";

function Usage({ total, free }: { total: number; free: number }) {
  const percent = usedPercent(total, free);
  return (
    <span className={levelClass[usageLevel(percent)]} title={`${formatBytes(total)} total`}>
      {formatPercent(percent)}
    </span>
  );
}

function StatusBadge({ agent, now }: { agent: AgentSummary; now: number }) {
  const online = agent.status === "online";
  return (
    <div className="flex flex-col gap-0.5">
      <Badge variant={online ? "secondary" : "destructive"} className="gap-1.5">
        <span
          aria-hidden
          className={`size-1.5 rounded-full ${online ? "bg-emerald-500" : "bg-destructive"}`}
        />
        {online ? "online" : "offline"}
      </Badge>
      <span className="text-muted-foreground text-xs">{formatAgo(agent.last_seen_at, now)}</span>
    </div>
  );
}

/** Pending updates in one cell: the count, then what needs attention. */
function UpdatesCell({ agent }: { agent: AgentSummary }) {
  if (agent.update_count === null) {
    return <span className="text-muted-foreground">—</span>;
  }
  const security = agent.security_update_count;
  const major = agent.major_update_count ?? 0;
  return (
    <div className="flex flex-wrap items-center justify-end gap-1.5">
      <span className="tabular-nums">
        {agent.update_count === 0 ? "up to date" : agent.update_count}
      </span>
      {security !== null && security > 0 && (
        <Badge variant="destructive" title="Security updates">
          {security} security
        </Badge>
      )}
      {major > 0 && (
        <Badge variant="outline" title="Updates that change the major version">
          {major} major
        </Badge>
      )}
      {agent.reboot_required && (
        <Badge
          variant="outline"
          className="border-amber-500/60"
          title="The host waits for a reboot"
        >
          reboot
        </Badge>
      )}
    </div>
  );
}

export function ServerTable({
  agents,
  now,
  onRemove,
}: {
  agents: AgentSummary[];
  now: number;
  onRemove: (agent: AgentSummary) => void;
}) {
  if (agents.length === 0) {
    return (
      <div className="text-muted-foreground rounded-lg border border-dashed p-10 text-center text-sm">
        No servers yet. Install the agent on a server with your enrollment token, or run{" "}
        <code className="bg-muted rounded px-1 py-0.5">daemon-agent -once</code> to test an install.
      </div>
    );
  }

  return (
    <div className="rounded-lg border">
      <Table>
        <TableHeader>
          <TableRow>
            <TableHead>Status</TableHead>
            <TableHead>Server</TableHead>
            <TableHead>OS</TableHead>
            <TableHead className="text-right">Load</TableHead>
            <TableHead className="text-right">Memory</TableHead>
            <TableHead className="text-right">Disk</TableHead>
            <TableHead className="text-right">Packages</TableHead>
            <TableHead className="text-right">Updates</TableHead>
            <TableHead>Agent</TableHead>
            <TableHead />
          </TableRow>
        </TableHeader>
        <TableBody>
          {agents.map((a) => {
            const m = a.last_metrics;
            return (
              <TableRow key={a.id}>
                <TableCell>
                  <StatusBadge agent={a} now={now} />
                </TableCell>
                <TableCell>
                  <a className="font-medium hover:underline" href={serverHref(a.id)}>
                    {a.hostname}
                  </a>
                  <div className="text-muted-foreground text-xs">
                    {a.arch} · {a.kernel || "unknown kernel"}
                  </div>
                </TableCell>
                <TableCell className="max-w-48 truncate" title={a.os}>
                  {a.os || "—"}
                </TableCell>
                <TableCell className="text-right tabular-nums">
                  {m ? (
                    <span
                      className={levelClass[loadLevel(m.load1, m.cpu_count)]}
                      title={`${m.cpu_count} CPUs`}
                    >
                      {m.load1.toFixed(2)}
                    </span>
                  ) : (
                    "—"
                  )}
                </TableCell>
                <TableCell className="text-right tabular-nums">
                  {m ? <Usage total={m.mem_total_bytes} free={m.mem_available_bytes} /> : "—"}
                </TableCell>
                <TableCell className="text-right tabular-nums">
                  {m ? <Usage total={m.disk_total_bytes} free={m.disk_free_bytes} /> : "—"}
                </TableCell>
                <TableCell className="text-right tabular-nums">{a.package_count ?? "—"}</TableCell>
                <TableCell className="text-right">
                  <UpdatesCell agent={a} />
                </TableCell>
                <TableCell className="text-muted-foreground font-mono text-xs">
                  {a.agent_version}
                </TableCell>
                <TableCell className="text-right">
                  {a.status === "offline" && (
                    <Button variant="ghost" size="sm" onClick={() => onRemove(a)}>
                      Remove
                    </Button>
                  )}
                </TableCell>
              </TableRow>
            );
          })}
        </TableBody>
      </Table>
    </div>
  );
}
