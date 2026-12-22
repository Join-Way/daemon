import type { VulnerablePackage } from "@/api/client";
import { Badge } from "@/components/ui/badge";
import { fixSummary } from "@/lib/vulnerabilities";
import { CopyableCommand } from "./CopyableCommand";
import { ExploitedBadge } from "./ExploitedBadge";

/** Binary packages named in a row before "and N more". */
const NAMED_PACKAGES = 6;

/** One source package: what updating it achieves and the command that does it. */
export function VulnerablePackageRow({ pkg }: { pkg: VulnerablePackage }) {
  const more = pkg.packages.length - NAMED_PACKAGES;
  return (
    <li className="flex min-w-0 flex-col gap-2 px-4 py-3">
      <div className="flex min-w-0 flex-col gap-1">
        <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
          <span className="font-semibold wrap-anywhere">{pkg.source_name}</span>
          <span className="font-mono text-xs wrap-anywhere">{pkg.installed_version}</span>
          <span className="flex flex-wrap items-center gap-1.5">
            {pkg.known_exploited > 0 && <ExploitedBadge count={pkg.known_exploited} />}
            {pkg.critical > 0 && <Badge variant="destructive">{pkg.critical} critical</Badge>}
            {pkg.high > 0 && <Badge variant="warn">{pkg.high} high</Badge>}
            <Badge variant="outline">{pkg.total} total</Badge>
          </span>
        </div>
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
    </li>
  );
}
