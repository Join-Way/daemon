import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect, useState } from "react";
import { type AgentSummary, api, UnauthorizedError } from "@/api/client";
import { AlertsPanel } from "@/components/AlertsPanel";
import { AppHeader } from "@/components/AppHeader";
import { LoginForm } from "@/components/LoginForm";
import { ServerPage } from "@/components/ServerPage";
import { ServersOverview } from "@/components/ServersOverview";
import { SitesPanel } from "@/components/SitesPanel";
import { useRoute } from "@/lib/route";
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

const retry = (count: number, err: Error) => !(err instanceof UnauthorizedError) && count < 3;

function Dashboard({ token, onLogout }: { token: string; onLogout: () => void }) {
  const now = useNow();
  const route = useRoute();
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
    queryFn: ({ signal }) => api.alerts(token, true, signal),
    ...common,
  });
  const removeAgent = useMutation({
    mutationFn: (id: string) => api.deleteAgent(token, id),
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: ["agents"] });
      void queryClient.invalidateQueries({ queryKey: ["alerts"] });
      void queryClient.invalidateQueries({ queryKey: ["sparklines"] });
    },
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
  const critical = alertList.filter((a) => a.severity === "critical").length;
  const anyError = [agents, checks, alerts].some((q) => q.isError);
  const updatedAt = agents.dataUpdatedAt ? new Date(agents.dataUpdatedAt).toISOString() : null;

  function confirmRemove(agent: AgentSummary) {
    if (window.confirm(`Forget ${agent.hostname}? Its agent token stops working.`)) {
      removeAgent.mutate(agent.id);
    }
  }

  const tab = route.view === "tab" ? route.tab : "servers";

  return (
    <div className="mx-auto flex max-w-[1360px] flex-col gap-6 px-4 py-6 sm:px-10">
      <AppHeader
        tab={tab}
        alertCount={alertList.length}
        critical={critical > 0}
        updatedAt={updatedAt}
        unreachable={anyError && !unauthorized}
        now={now}
        onLogout={onLogout}
      />
      <main className="flex flex-col gap-6">
        {route.view === "server" ? (
          <ServerPage token={token} id={route.id} now={now} />
        ) : (
          <>
            <h1 className="sr-only capitalize">{route.tab}</h1>
            {tab === "servers" &&
              (agents.data && checks.data && alerts.data ? (
                <ServersOverview
                  token={token}
                  agents={agentList}
                  alerts={alertList}
                  checks={checkList}
                  now={now}
                  onRemove={confirmRemove}
                />
              ) : (
                <p className="text-sm text-muted-foreground">Loading…</p>
              ))}
            {tab === "sites" && checks.data && (
              <SitesPanel token={token} checks={checkList} now={now} />
            )}
            {tab === "alerts" && alerts.data && (
              <AlertsPanel
                token={token}
                openAlerts={alertList}
                telegramEnabled={alerts.data.telegram_enabled}
                now={now}
                onUnauthorized={onLogout}
              />
            )}
          </>
        )}
      </main>
    </div>
  );
}

export function App() {
  const [token, setToken] = useAdminToken();
  if (!token) return <LoginForm onLogin={setToken} />;
  return <Dashboard token={token} onLogout={() => setToken(null)} />;
}
