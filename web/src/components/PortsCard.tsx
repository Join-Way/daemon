import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { api, UnauthorizedError } from "@/api/client";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import {
  addressText,
  groupPorts,
  PORTS_NOT_SEEN,
  type PortRow,
  portsNoLongerReported,
  portsSent,
  usualService,
} from "@/lib/ports";

const retry = (count: number, err: Error) => !(err instanceof UnauthorizedError) && count < 3;

function Row({
  row,
  pending,
  onExpect,
}: {
  row: PortRow;
  pending: boolean;
  onExpect: (row: PortRow) => void;
}) {
  const service = usualService(row.protocol, row.port);
  const isNew = row.newAddresses.length > 0;
  return (
    <li className="flex flex-wrap items-center gap-x-3 gap-y-1 px-4 py-2.5">
      <span className="w-24 font-mono text-[13px] font-semibold tabular-nums">
        {row.protocol} {row.port}
      </span>
      <span className="min-w-0 flex-1 basis-40 text-muted-foreground wrap-anywhere">
        {addressText(row)}
        {service && ` · usually ${service}`}
      </span>
      {isNew && (
        <>
          <Badge variant="outline" className="border-warn-text text-warn-text">
            New
          </Badge>
          <Button
            variant="outline"
            size="sm"
            disabled={pending}
            aria-label={`Mark ${row.protocol} ${row.port} on ${addressText(row)} as expected`}
            onClick={() => onExpect(row)}
          >
            Mark as expected
          </Button>
        </>
      )}
    </li>
  );
}

function Group({
  title,
  rows,
  pending,
  onExpect,
}: {
  title: string;
  rows: PortRow[];
  pending: boolean;
  onExpect: (row: PortRow) => void;
}) {
  if (rows.length === 0) return null;
  return (
    <div className="flex flex-col gap-1.5">
      <h3 className="text-sm font-medium">{title}</h3>
      <ul className="divide-y rounded-lg border text-sm">
        {rows.map((r) => (
          <Row key={r.key} row={r} pending={pending} onExpect={onExpect} />
        ))}
      </ul>
    </div>
  );
}

/** What one server listens on. */
export function PortsCard({
  token,
  id,
  capabilities,
  now,
}: {
  token: string;
  id: string;
  capabilities: Record<string, unknown>;
  now: number;
}) {
  const [showLoopback, setShowLoopback] = useState(false);
  const queryClient = useQueryClient();
  const result = useQuery({
    queryKey: ["ports", token, id],
    queryFn: ({ signal }) => api.agentPorts(token, id, signal),
    refetchInterval: 15_000,
    retry,
  });
  const expect = useMutation({
    mutationFn: async (row: PortRow) => {
      for (const address of row.newAddresses) {
        await api.acceptPort(token, id, { protocol: row.protocol, address, port: row.port });
      }
    },
    onSettled: () => {
      void queryClient.invalidateQueries({ queryKey: ["ports", token, id] });
      void queryClient.invalidateQueries({ queryKey: ["alerts"] });
    },
  });
  const data = result.data;
  const groups = groupPorts(data?.ports ?? []);
  const stale = data !== undefined && portsNoLongerReported(data.status, capabilities);
  const sent = portsSent(data?.reported_at ?? null, !stale, now);
  const onExpect = (row: PortRow) => expect.mutate(row);
  const shared = { pending: expect.isPending, onExpect };

  return (
    <Card>
      <CardHeader>
        <CardTitle>Listening ports</CardTitle>
        <CardDescription>
          TCP and UDP ports that accept traffic
          {sent && ` · ${sent}`}
        </CardDescription>
      </CardHeader>
      <CardContent className="flex flex-col gap-4">
        {result.isPending && <p className="text-sm text-muted-foreground">Loading…</p>}
        {result.isError && (
          <div className="flex flex-wrap items-center gap-2 text-sm" role="status">
            <p className="text-warn-text wrap-anywhere">
              Could not load the ports: {result.error.message}
            </p>
            <Button variant="outline" size="sm" onClick={() => void result.refetch()}>
              Retry
            </Button>
          </div>
        )}
        {stale && (
          <p className="text-sm text-warn-text" role="status">
            The agent on this server no longer reports its ports (an older daemon-agent?), so this
            list is out of date and new ports are not noticed. Upgrade it on this server.
          </p>
        )}
        {data?.status === "not_reported" && (
          <p className="text-sm" role="status">
            This agent has not reported its ports. An older daemon-agent cannot: upgrade it on this
            server.
          </p>
        )}
        {data?.status === "error" && (
          <p className="text-sm text-warn-text wrap-anywhere" role="status">
            The agent cannot read the ports: {data.error}.
            {data.ports.length > 0 ? " The list below is the last one it could read." : ""}
          </p>
        )}
        {data?.truncated && (
          <p className="text-sm text-warn-text" role="status">
            This server listens on more ports than daemon keeps, so the list is incomplete.
          </p>
        )}
        {data?.status === "ok" && !stale && data.ports.length === 0 && (
          <p className="text-sm">Nothing listens on this server.</p>
        )}
        {expect.isError && (
          <p className="text-sm text-crit-text wrap-anywhere" role="alert">
            Could not mark the port: {expect.error.message}
          </p>
        )}
        <Group title="On all addresses or a public one" rows={groups.exposed} {...shared} />
        <Group title="Private network" rows={groups.private} {...shared} />
        {groups.loopback.length > 0 && (
          <div className="flex flex-col gap-1.5">
            <Button
              variant="ghost"
              size="sm"
              className="w-fit"
              aria-expanded={showLoopback}
              onClick={() => setShowLoopback(!showLoopback)}
            >
              {showLoopback ? "Hide" : "Show"} {groups.loopback.length} on this server only
            </Button>
            {showLoopback && <Group title="This server only" rows={groups.loopback} {...shared} />}
          </div>
        )}
        <p className="text-xs text-muted-foreground">{PORTS_NOT_SEEN}</p>
      </CardContent>
    </Card>
  );
}
