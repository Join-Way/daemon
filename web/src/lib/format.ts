/** Share of `total` that is used, as 0–100, or null when unknown. */
export function usedPercent(total: number, free: number): number | null {
  if (!total || total <= 0) return null;
  const used = ((total - free) / total) * 100;
  return Math.min(100, Math.max(0, used));
}

export function formatPercent(value: number | null): string {
  return value === null ? "—" : `${Math.round(value)}%`;
}

const UNITS = ["B", "KB", "MB", "GB", "TB", "PB"];

export function formatBytes(bytes: number): string {
  if (!bytes) return "—";
  let value = bytes;
  let unit = 0;
  while (value >= 1024 && unit < UNITS.length - 1) {
    value /= 1024;
    unit += 1;
  }
  return `${value >= 10 || unit === 0 ? Math.round(value) : value.toFixed(1)} ${UNITS[unit]}`;
}

/** "12s ago", "5m ago", "3h ago", "2d ago"; "never" for null. */
export function formatAgo(iso: string | null, now: number = Date.now()): string {
  if (!iso) return "never";
  const seconds = Math.max(0, Math.round((now - new Date(iso).getTime()) / 1000));
  if (seconds < 60) return `${seconds}s ago`;
  const minutes = Math.floor(seconds / 60);
  if (minutes < 60) return `${minutes}m ago`;
  const hours = Math.floor(minutes / 60);
  if (hours < 48) return `${hours}h ago`;
  return `${Math.floor(hours / 24)}d ago`;
}

export type Level = "ok" | "warn" | "crit";

/** Usage level for colouring: ≥90% critical, ≥75% warning. */
export function usageLevel(percent: number | null): Level {
  if (percent === null) return "ok";
  if (percent >= 90) return "crit";
  if (percent >= 75) return "warn";
  return "ok";
}

/** Load per CPU: ≥2 critical, ≥1 warning. */
export function loadLevel(load1: number, cpus: number): Level {
  if (!cpus) return "ok";
  const perCpu = load1 / cpus;
  if (perCpu >= 2) return "crit";
  if (perCpu >= 1) return "warn";
  return "ok";
}

/** Whole days from now until `iso` (negative when past), or null. */
export function daysUntil(iso: string | null | undefined, now: number = Date.now()): number | null {
  if (!iso) return null;
  return Math.floor((new Date(iso).getTime() - now) / 86_400_000);
}

/** Expiry level: past or ≤ critDays is critical, ≤ warnDays is a warning. */
export function expiryLevel(days: number | null, warnDays: number, critDays: number): Level {
  if (days === null) return "ok";
  if (days <= critDays) return "crit";
  if (days <= warnDays) return "warn";
  return "ok";
}

/** "45m", "7h 12m", "12d 3h". */
export function formatUptime(seconds: number): string {
  if (!seconds || seconds < 0) return "—";
  const minutes = Math.floor(seconds / 60);
  const hours = Math.floor(minutes / 60);
  const days = Math.floor(hours / 24);
  if (days > 0) return `${days}d ${hours % 24}h`;
  if (hours > 0) return `${hours}h ${minutes % 60}m`;
  return `${minutes}m`;
}
