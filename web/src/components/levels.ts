import type { Level } from "@/lib/format";

/** Text colour per level, shared by every table. */
export const levelClass: Record<Level, string> = {
  ok: "",
  warn: "text-amber-600 dark:text-amber-400 font-medium",
  crit: "text-destructive font-semibold",
};
