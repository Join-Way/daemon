import { useState } from "react";
import { Button } from "@/components/ui/button";
import type { AttentionItem } from "@/lib/attention";
import { CopyableCommand } from "./CopyableCommand";
import { SeverityChip } from "./SeverityChip";

/** Items shown before "Show all", so a large fleet does not bury the table. */
const PAGE = 5;

function Item({ item, number }: { item: AttentionItem; number: number }) {
  return (
    <li className="flex flex-wrap items-start gap-4 border-b p-4 last:border-b-0 sm:px-5">
      <span
        aria-hidden
        className={`rounded-md px-2 py-1.5 font-mono text-[13px] leading-none font-semibold tabular-nums ${
          number === 1 ? "bg-foreground text-background" : "bg-muted"
        }`}
      >
        {String(number).padStart(2, "0")}
      </span>
      <div className="flex min-w-0 flex-1 basis-72 flex-col gap-2">
        <div className="flex flex-wrap items-center gap-2.5">
          <h3 className="text-base font-semibold wrap-anywhere">{item.title}</h3>
          <SeverityChip severity={item.severity} note={item.age} />
        </div>
        <p className="text-muted-foreground wrap-anywhere">{item.text}</p>
        {item.commands.map((c) => (
          <CopyableCommand key={c} command={c} />
        ))}
      </div>
      <Button asChild variant="outline" size="sm" className="max-w-full self-center">
        <a href={item.link.href}>
          <span className="truncate">{item.link.label}</span>
        </a>
      </Button>
    </li>
  );
}

export function AttentionList({
  items,
  servers,
  sites,
}: {
  items: AttentionItem[];
  servers: number;
  sites: number;
}) {
  const [all, setAll] = useState(false);
  if (items.length === 0) {
    return (
      <p className="rounded-xl border bg-card px-5 py-4 text-sm">
        Nothing needs you. {servers} {servers === 1 ? "server" : "servers"}, {sites}{" "}
        {sites === 1 ? "site" : "sites"} fine.
      </p>
    );
  }
  const shown = all ? items : items.slice(0, PAGE);
  return (
    <section
      aria-labelledby="attention-title"
      className="overflow-hidden rounded-xl border bg-card text-sm"
    >
      <div className="flex flex-wrap items-baseline justify-between gap-2 border-b px-4 py-3.5 sm:px-5">
        <h2 id="attention-title" className="text-base font-semibold">
          Needs you now
        </h2>
        <span className="font-mono text-xs text-muted-foreground">
          {items.length} to fix · most urgent first
        </span>
      </div>
      <ol>
        {shown.map((item, i) => (
          <Item key={item.key} item={item} number={i + 1} />
        ))}
      </ol>
      {items.length > PAGE && (
        <div className="border-t px-4 py-3 sm:px-5">
          <Button variant="ghost" size="sm" aria-expanded={all} onClick={() => setAll(!all)}>
            {all ? "Show fewer" : `Show all ${items.length}`}
          </Button>
        </div>
      )}
    </section>
  );
}
