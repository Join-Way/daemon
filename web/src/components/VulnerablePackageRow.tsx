import { ChevronRight } from "lucide-react";
import { useId } from "react";
import type { VulnerablePackage } from "@/api/client";
import { Badge } from "@/components/ui/badge";
import { fixSummary, type VulnerabilityFilter } from "@/lib/vulnerabilities";
import { CopyableCommand } from "./CopyableCommand";
import { ExploitedBadge } from "./ExploitedBadge";
import { PackageFindings } from "./PackageFindings";

/** Binary packages named in a row before "and N more". */
const NAMED_PACKAGES = 6;

/**
 * One source package: what updating it achieves and the command that does it,
 * and, once opened, its single findings.
 */
export function VulnerablePackageRow({
  pkg,
  token,
  id,
  filter,
  revision,
  open,
  onToggle,
}: {
  pkg: VulnerablePackage;
  token: string;
  id: string;
  filter: VulnerabilityFilter;
  revision: string;
  open: boolean;
  onToggle: () => void;
}) {
  const panel = useId();
  const more = pkg.packages.length - NAMED_PACKAGES;
  return (
    <li className="flex min-w-0 flex-col gap-2 px-4 py-3">
      <div className="flex min-w-0 flex-col gap-1">
        <button
          type="button"
          aria-expanded={open}
          aria-controls={open ? panel : undefined}
          onClick={onToggle}
          className="-mx-1 flex min-w-0 items-start gap-2 rounded-sm px-1 py-0.5 text-left hover:bg-muted"
        >
          <ChevronRight
            aria-hidden
            className={`mt-0.5 size-4 shrink-0 text-muted-foreground ${open ? "rotate-90" : ""}`}
          />
          <span className="flex min-w-0 flex-wrap items-center gap-x-3 gap-y-1">
            <span className="font-semibold wrap-anywhere">{pkg.source_name}</span>
            <span className="font-mono text-xs wrap-anywhere">{pkg.installed_version}</span>
            <span className="flex flex-wrap items-center gap-1.5">
              {pkg.known_exploited > 0 && <ExploitedBadge count={pkg.known_exploited} />}
              {pkg.critical > 0 && <Badge variant="destructive">{pkg.critical} critical</Badge>}
              {pkg.high > 0 && <Badge variant="warn">{pkg.high} high</Badge>}
              <Badge variant="outline">{pkg.total} total</Badge>
            </span>
          </span>
        </button>
        <span
          className="text-xs text-muted-foreground wrap-anywhere"
          title={pkg.packages.join(", ")}
        >
          {pkg.packages.slice(0, NAMED_PACKAGES).join(", ")}
          {more > 0 && ` and ${more} more`}
        </span>
      </div>
      <p className="font-medium">{fixSummary(pkg)}</p>
      {pkg.fix_command !== null && <CopyableCommand command={pkg.fix_command} />}
      {pkg.fix_command === null && pkg.fixable > 0 && (
        <p className="text-muted-foreground">
          No command is offered: a package name here is not safe to paste into a shell.
        </p>
      )}
      {pkg.needs_reboot && <p className="text-warn-text">Reboot afterwards.</p>}
      {open && (
        <div id={panel}>
          <PackageFindings token={token} id={id} pkg={pkg} filter={filter} revision={revision} />
        </div>
      )}
    </li>
  );
}
