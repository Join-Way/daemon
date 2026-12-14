import { CircleX, TriangleAlert } from "lucide-react";
import { Badge } from "@/components/ui/badge";
import type { Severity } from "@/lib/attention";

/** Severity as an icon and a word, with an optional age or note after it. */
export function SeverityChip({ severity, note }: { severity: Severity; note?: string | null }) {
  const critical = severity === "critical";
  const Icon = critical ? CircleX : TriangleAlert;
  return (
    <Badge variant={critical ? "destructive" : "warn"}>
      <Icon aria-hidden />
      {note ? `${severity} · ${note}` : severity}
    </Badge>
  );
}
