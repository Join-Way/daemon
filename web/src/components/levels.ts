import type { Level } from "@/lib/format";

/** Text colour per level, shared by every table. */
export const levelClass: Record<Level, string> = {
  ok: "",
  warn: "text-warn-text font-medium",
  crit: "text-crit-text font-semibold",
};
