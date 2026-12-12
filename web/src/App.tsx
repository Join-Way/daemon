import { useQuery } from "@tanstack/react-query";
import { useEffect, useState } from "react";
import { fetchAgents, UnauthorizedError } from "@/api/client";
import { LoginForm } from "@/components/LoginForm";
import { ServerTable } from "@/components/ServerTable";
import { Button } from "@/components/ui/button";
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

function Dashboard({ token, onLogout }: { token: string; onLogout: () => void }) {
  const now = useNow();
  const query = useQuery({
    queryKey: ["agents", token],
    queryFn: ({ signal }) => fetchAgents(token, signal),
    refetchInterval: REFRESH_MS,
    retry: (count, err) => !(err instanceof UnauthorizedError) && count < 3,
  });

  useEffect(() => {
    if (query.error instanceof UnauthorizedError) onLogout();
  }, [query.error, onLogout]);

  const agents = query.data?.agents ?? [];
  const online = agents.filter((a) => a.status === "online").length;
  const updatedAt = query.dataUpdatedAt ? new Date(query.dataUpdatedAt).toISOString() : null;

  return (
    <div className="mx-auto flex max-w-7xl flex-col gap-6 p-6">
      <header className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight">Servers</h1>
          <p className="text-muted-foreground text-sm">
            {query.isPending
              ? "Loading…"
              : `${agents.length} total · ${online} online · ${agents.length - online} offline`}
          </p>
        </div>
        <div className="flex items-center gap-3">
          <span className="text-muted-foreground text-xs" aria-live="polite">
            {query.isError && !(query.error instanceof UnauthorizedError)
              ? "Server unreachable, retrying…"
              : updatedAt && `Updated ${formatAgo(updatedAt, now)}`}
          </span>
          <Button variant="outline" size="sm" onClick={onLogout}>
            Sign out
          </Button>
        </div>
      </header>
      {query.data && <ServerTable agents={agents} now={now} />}
    </div>
  );
}

export function App() {
  const [token, setToken] = useAdminToken();
  if (!token) return <LoginForm onLogin={setToken} />;
  return <Dashboard token={token} onLogout={() => setToken(null)} />;
}
