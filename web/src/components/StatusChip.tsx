import { CircleCheck, CircleDashed, CircleX } from "lucide-react";
import { Badge } from "@/components/ui/badge";

const TONES = {
  ok: { variant: "ok", Icon: CircleCheck },
  crit: { variant: "destructive", Icon: CircleX },
  idle: { variant: "outline", Icon: CircleDashed },
} as const;

/** A state as an icon and a word, so it never rests on colour. */
export function StatusChip({ tone, label }: { tone: keyof typeof TONES; label: string }) {
  const { variant, Icon } = TONES[tone];
  return (
    <Badge variant={variant}>
      <Icon aria-hidden />
      {label}
    </Badge>
  );
}
