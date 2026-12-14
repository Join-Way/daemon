import { Check, Copy } from "lucide-react";
import { useRef, useState } from "react";

/** A command to run, with a copy button. Selects the text where copying is not allowed. */
export function CopyableCommand({ command }: { command: string }) {
  const code = useRef<HTMLElement>(null);
  const [copied, setCopied] = useState(false);

  async function copy() {
    try {
      // Only on https or localhost; a plain-http LAN dashboard has no clipboard.
      await navigator.clipboard.writeText(command);
      setCopied(true);
      setTimeout(() => setCopied(false), 2000);
    } catch {
      if (code.current) window.getSelection()?.selectAllChildren(code.current);
    }
  }

  return (
    <div className="flex max-w-full items-start gap-2 self-start rounded-md border bg-background py-1.5 pr-1.5 pl-2.5">
      <code ref={code} className="min-w-0 py-0.5 text-[13px] wrap-anywhere">
        {command}
      </code>
      <button
        type="button"
        onClick={copy}
        aria-label={`Copy command: ${command}`}
        title="Copy"
        className="shrink-0 rounded-sm p-1 text-muted-foreground hover:bg-muted hover:text-foreground"
      >
        {copied ? (
          <Check aria-hidden className="size-3.5 text-ok-text" />
        ) : (
          <Copy aria-hidden className="size-3.5" />
        )}
      </button>
      <span role="status" className="sr-only">
        {copied ? "Copied" : ""}
      </span>
    </div>
  );
}
