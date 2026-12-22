import { CircleHelp, CircleX, Info, TriangleAlert } from "lucide-react";
import type { Vulnerability } from "@/api/client";
import { Badge } from "@/components/ui/badge";
import type { Severity } from "@/lib/attention";

const STYLE = {
  critical: { variant: "destructive", Icon: CircleX },
  high: { variant: "warn", Icon: TriangleAlert },
  warning: { variant: "warn", Icon: TriangleAlert },
  medium: { variant: "outline", Icon: Info },
  low: { variant: "outline", Icon: Info },
  unknown: { variant: "outline", Icon: CircleHelp },
} as const;

/** Severity as an icon and a word, with an optional age or note after it. */
export function SeverityChip({
  severity,
  note,
}: {
  severity: Severity | Vulnerability["severity"];
  note?: string | null;
}) {
  const { variant, Icon } = STYLE[severity];
  return (
    <Badge variant={variant}>
      <Icon aria-hidden />
      {note ? `${severity} · ${note}` : severity}
    </Badge>
  );
}
