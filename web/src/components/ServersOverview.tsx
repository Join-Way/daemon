import { useQuery } from "@tanstack/react-query";
import { useMemo } from "react";
import type { AgentSummary, AlertOut, CheckOut } from "@/api/client";
import { api, UnauthorizedError } from "@/api/client";
import { attentionItems } from "@/lib/attention";
import { AttentionList } from "./AttentionList";
import { ServerTable } from "./ServerTable";
import { StatsStrip } from "./StatsStrip";

const retry = (count: number, err: Error) => !(err instanceof UnauthorizedError) && count < 3;

/** The Servers screen: headline numbers, what to fix, then every server. */
export function ServersOverview({
  token,
  agents,
  alerts,
  checks,
  now,
  onRemove,
}: {
  token: string;
  agents: AgentSummary[];
  alerts: AlertOut[];
  checks: CheckOut[];
  now: number;
  onRemove: (agent: AgentSummary) => void;
}) {
  // History comes from 5-minute rollups: asking more often gains nothing.
  const sparklines = useQuery({
    queryKey: ["sparklines", token],
    queryFn: ({ signal }) => api.sparklines(token, signal),
    refetchInterval: 60_000,
    retry,
  });
  const items = attentionItems(agents, alerts, checks, now);
  const ids = items.flatMap((i) => i.agentIds).join();
  const attentionIds = useMemo(() => new Set(ids.split(",")), [ids]);

  return (
    <div className="flex flex-col gap-6">
      <StatsStrip agents={agents} checks={checks} sparklines={sparklines.data} now={now} />
      {(agents.length > 0 || checks.length > 0) && (
        <AttentionList items={items} servers={agents.length} sites={checks.length} />
      )}
      <ServerTable
        agents={agents}
        sparklines={sparklines.data}
        attentionIds={attentionIds}
        now={now}
        onRemove={onRemove}
      />
    </div>
  );
}
