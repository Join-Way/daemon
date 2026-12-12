import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect, useState } from "react";
import { type AgentSummary, api, UnauthorizedError } from "@/api/client";
import { AlertsPanel } from "@/components/AlertsPanel";
import { LoginForm } from "@/components/LoginForm";
import { ServerTable } from "@/components/ServerTable";
import { SitesPanel } from "@/components/SitesPanel";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { formatAgo } from "@/lib/format";
import { useAdminToken } from "@/lib/token";

const REFRESH_MS = 10_000;

/** Re-renders every second so "x seconds ago" labels stay current. */
function useNow(): number {
  const [now, setNow] = useState(() => Date.now());
  useEffect(() => {
    const id = setInterval(() => setNow(Date.now()), 1000);
    return () => clearInterval(id);
  }, []);
  return now;
}

const TABS = ["servers", "sites", "alerts"] as const;
type Tab = (typeof TABS)[number];

function tabFromHash(): Tab {
  const hash = window.location.hash.slice(1);
  return (TABS as readonly string[]).includes(hash) ? (hash as Tab) : "servers";
}

/** The active tab, kept in location.hash so it survives reloads and can be linked. */
function useHashTab(): [Tab, (tab: string) => void] {
  const [tab, setTab] = useState<Tab>(tabFromHash);
  useEffect(() => {
    const onHash = () => setTab(tabFromHash());
    window.addEventListener("hashchange", onHash);
    return () => window.removeEventListener("hashchange", onHash);
  }, []);
  const select = (next: string) => {
    window.history.replaceState(null, "", `#${next}`);
    setTab(tabFromHash());
  };
  return [tab, select];
}

const retry = (count: number, err: Error) => !(err instanceof UnauthorizedError) && count < 3;

function Dashboard({ token, onLogout }: { token: string; onLogout: () => void }) {
  const now = useNow();
  const [tab, setTab] = useHashTab();
  const queryClient = useQueryClient();
  const common = { refetchInterval: REFRESH_MS, retry } as const;
  const agents = useQuery({
    queryKey: ["agents", token],
    queryFn: ({ signal }) => api.agents(token, signal),
    ...common,
  });
  const checks = useQuery({
    queryKey: ["checks", token],
    queryFn: ({ signal }) => api.checks(token, signal),
    ...common,
  });
  const alerts = useQuery({
    queryKey: ["alerts", token],
    queryFn: ({ signal }) => api.alerts(token, signal),
    ...common,
  });
  const removeAgent = useMutation({
    mutationFn: (id: string) => api.deleteAgent(token, id),
    onSuccess: () => void queryClient.invalidateQueries({ queryKey: ["agents"] }),
  });

  const unauthorized = [agents.error, checks.error, alerts.error].some(
    (e) => e instanceof UnauthorizedError,
  );
  useEffect(() => {
    if (unauthorized) onLogout();
  }, [unauthorized, onLogout]);

  const agentList = agents.data?.agents ?? [];
  const checkList = checks.data?.checks ?? [];
  const alertList = alerts.data?.alerts ?? [];
  const online = agentList.filter((a) => a.status === "online").length;
  const sitesDown = checkList.filter((c) => c.status === "down").length;
  const critical = alertList.filter((a) => a.severity === "critical").length;
  const anyError = [agents, checks, alerts].some((q) => q.isError);
  const updatedAt = agents.dataUpdatedAt ? new Date(agents.dataUpdatedAt).toISOString() : null;

  function confirmRemove(agent: AgentSummary) {
    if (window.confirm(`Forget ${agent.hostname}? Its agent token stops working.`)) {
      removeAgent.mutate(agent.id);
    }
  }

  return (
    <div className="mx-auto flex max-w-7xl flex-col gap-6 p-6">
      <header className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight">daemon</h1>
          <p className="text-muted-foreground text-sm">
            {agents.isPending
              ? "Loading…"
              : `${agentList.length} servers · ${online} online · ${checkList.length} sites · ${sitesDown} down`}
          </p>
        </div>
        <div className="flex items-center gap-3">
          <span className="text-muted-foreground text-xs" aria-live="polite">
            {anyError && !unauthorized
              ? "Server unreachable, retrying…"
              : updatedAt && `Updated ${formatAgo(updatedAt, now)}`}
          </span>
          <Button variant="outline" size="sm" onClick={onLogout}>
            Sign out
          </Button>
        </div>
      </header>

      <Tabs value={tab} onValueChange={setTab} className="gap-4">
        <TabsList>
          <TabsTrigger value="servers">Servers</TabsTrigger>
          <TabsTrigger value="sites">Sites</TabsTrigger>
          <TabsTrigger value="alerts" className="gap-1.5">
            Alerts
            {alertList.length > 0 && (
              <Badge variant={critical > 0 ? "destructive" : "outline"}>{alertList.length}</Badge>
            )}
          </TabsTrigger>
        </TabsList>
        <TabsContent value="servers">
          {agents.data && <ServerTable agents={agentList} now={now} onRemove={confirmRemove} />}
        </TabsContent>
        <TabsContent value="sites">
          {checks.data && <SitesPanel token={token} checks={checkList} now={now} />}
        </TabsContent>
        <TabsContent value="alerts">
          {alerts.data && (
            <AlertsPanel
              alerts={alertList}
              telegramEnabled={alerts.data.telegram_enabled}
              now={now}
            />
          )}
        </TabsContent>
      </Tabs>
    </div>
  );
}

export function App() {
  const [token, setToken] = useAdminToken();
  if (!token) return <LoginForm onLogin={setToken} />;
  return <Dashboard token={token} onLogout={() => setToken(null)} />;
}
