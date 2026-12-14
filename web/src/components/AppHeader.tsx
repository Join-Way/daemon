import { LogoMark } from "@/components/LogoMark";
import { ThemeToggle } from "@/components/ThemeToggle";
import { Button } from "@/components/ui/button";
import { formatAgo } from "@/lib/format";
import { TABS, type Tab } from "@/lib/route";

const LABEL: Record<Tab, string> = { servers: "Servers", sites: "Sites", alerts: "Alerts" };

function AlertsBadge({ count, critical }: { count: number; critical: boolean }) {
  if (count === 0) return null;
  return (
    <span
      className={`rounded-full px-1.5 py-0.5 font-mono text-[11px] leading-none font-semibold tabular-nums ${
        critical ? "bg-crit text-white dark:text-background" : "border bg-card text-foreground"
      }`}
    >
      {count}
      <span className="sr-only">{critical ? " open, some critical" : " open"}</span>
    </span>
  );
}

/** Whether what is on screen is current: a dot and words, never colour alone. */
function Live({
  updatedAt,
  unreachable,
  now,
}: {
  updatedAt: string | null;
  unreachable: boolean;
  now: number;
}) {
  return (
    <span className="flex items-center gap-1.5 font-mono text-xs text-muted-foreground">
      <span
        aria-hidden
        className={`size-1.5 rounded-full ${unreachable ? "bg-crit" : updatedAt ? "bg-ok" : "bg-muted-foreground"}`}
      />
      <span role="status">
        {unreachable && <span className="text-crit-text">Server unreachable, retrying…</span>}
      </span>
      {!unreachable && (updatedAt ? `live · ${formatAgo(updatedAt, now)}` : "connecting…")}
    </span>
  );
}

export function AppHeader({
  tab,
  alertCount,
  critical,
  updatedAt,
  unreachable,
  now,
  onLogout,
}: {
  tab: Tab;
  alertCount: number;
  critical: boolean;
  updatedAt: string | null;
  unreachable: boolean;
  now: number;
  onLogout: () => void;
}) {
  return (
    <header className="flex flex-wrap items-center justify-between gap-4">
      <div className="flex flex-wrap items-center gap-x-7 gap-y-3">
        <a href="#servers" className="flex items-center gap-2.5 rounded-md">
          <LogoMark className="size-6.5" />
          <span className="text-lg font-bold tracking-tight">daemon</span>
        </a>
        <nav aria-label="Main" className="flex flex-wrap gap-1 text-sm">
          {TABS.map((t) => (
            <a
              key={t}
              href={`#${t}`}
              aria-current={t === tab ? "page" : undefined}
              className="flex items-center gap-1.5 rounded-lg px-3 py-2 text-muted-foreground hover:text-foreground aria-[current=page]:bg-muted aria-[current=page]:text-foreground"
            >
              {LABEL[t]}
              {t === "alerts" && <AlertsBadge count={alertCount} critical={critical} />}
            </a>
          ))}
        </nav>
      </div>
      <div className="flex flex-wrap items-center gap-3.5">
        <Live updatedAt={updatedAt} unreachable={unreachable} now={now} />
        <ThemeToggle />
        <Button variant="outline" size="sm" onClick={onLogout}>
          Sign out
        </Button>
      </div>
    </header>
  );
}
