/**
 * What needs someone now, derived from the agents, open alerts and site
 * checks already on screen. Live data decides what is listed; an alert only
 * adds what the lists do not carry (since when, why, certificate expiry), so
 * one problem never shows twice.
 */
import type { AgentSummary, AlertOut, CheckOut } from "@/api/client";
import { formatAgo, usedPercent } from "./format";
import { serverHref } from "./route";
import { KEV_NOT_LOADED } from "./vulnerabilities";

export type Severity = "critical" | "warning";

export type AttentionItem = {
  /** "<kind>:<subject>", unique in the list. */
  key: string;
  severity: Severity;
  title: string;
  /** How long it has been so, when known. */
  age: string | null;
  text: string;
  commands: string[];
  link: { href: string; label: string };
  /** The servers this item is about. */
  agentIds: string[];
};

export const MEMORY_WARNING_PCT = 90;
/** Host names spelled out in one sentence before "and N more". */
const NAMED_HOSTS = 5;

type Manager = NonNullable<AgentSummary["package_manager"]>;

const UPGRADE: Record<Manager, string> = {
  apt: "sudo apt-get update && sudo apt-get upgrade",
  dnf: "sudo dnf upgrade --security",
  yum: "sudo yum update --security",
  apk: "sudo apk upgrade",
};

/** Most urgent first among equal severities. */
const KIND_ORDER = [
  "agent_offline",
  "site_down",
  "exploited_vulnerabilities",
  "kev_not_loaded",
  "new_listening_ports",
  "disk",
  "cert_expiring",
  "domain_expiring",
  "security_updates",
  "reboot_required",
  "memory",
];

/** One shell word, safe to paste whatever the value holds. */
export function shellQuote(value: string): string {
  return `'${value.replaceAll("'", "'\\''")}'`;
}

/** "14m", "3d": formatAgo without the "ago". */
export function age(iso: string | null | undefined, now: number): string | null {
  return iso ? formatAgo(iso, now).replace(" ago", "") : null;
}

const server = (agent: AgentSummary) => ({
  href: serverHref(agent.id),
  label: `Open ${agent.hostname}`,
});
const sites = { href: "#sites", label: "Open sites" };

const OFFLINE_COMMANDS = ["sudo systemctl status daemon-agent", "journalctl -u daemon-agent -n 50"];

/** One item however many hosts are silent, so they cannot fill the list. */
function offline(hosts: AgentSummary[], now: number): AttentionItem | null {
  // A host never heard from counts as the longest silent.
  const seen = (a: AgentSummary) => new Date(a.last_seen_at ?? 0).getTime();
  const silent = [...hosts].sort((a, b) => seen(a) - seen(b));
  const [longest] = silent;
  if (!longest) return null;
  const one = silent.length === 1;
  const named = silent
    .slice(0, NAMED_HOSTS)
    .map((a) => `${a.hostname} ${formatAgo(a.last_seen_at, now)}`)
    .join(", ");
  const more = silent.length > NAMED_HOSTS ? ` and ${silent.length - NAMED_HOSTS} more` : "";
  const since = age(longest.last_seen_at, now);
  return {
    key: `agent_offline:${one ? longest.id : "fleet"}`,
    severity: "critical",
    title: one
      ? `${longest.hostname} stopped reporting`
      : `${silent.length} servers stopped reporting`,
    age: one || !since ? since : `longest ${since}`,
    text: one
      ? `Last heartbeat ${formatAgo(longest.last_seen_at, now)}. The host may be down, or the agent stopped.`
      : `Last heartbeat: ${named}${more}. The hosts may be down, or their agents stopped. Check each one.`,
    commands: OFFLINE_COMMANDS,
    link: server(longest),
    agentIds: silent.map((a) => a.id),
  };
}

function siteDown(check: CheckOut, alert: AlertOut | undefined, now: number): AttentionItem {
  return {
    key: `site_down:${check.id}`,
    severity: "critical",
    title: `${check.name} is down`,
    age: age(alert?.opened_at, now),
    text: `${check.url}${check.last_error ? ` · ${check.last_error}` : ""}`,
    commands: [`curl -sSI ${shellQuote(check.url)}`],
    link: sites,
    agentIds: [],
  };
}

/** One item for every host with security updates waiting. */
function securityUpdates(
  hosts: { agent: AgentSummary; count: number }[],
  now: number,
): AttentionItem | null {
  const [worst] = [...hosts].sort((a, b) => b.count - a.count);
  if (!worst) return null;
  const total = hosts.reduce((sum, h) => sum + h.count, 0);
  const oldest = hosts
    .map((h) => h.agent.oldest_security_update_at)
    .filter((t) => t !== null)
    .sort((a, b) => Date.parse(a) - Date.parse(b))[0];
  const named = [...hosts]
    .sort((a, b) => b.count - a.count)
    .slice(0, NAMED_HOSTS)
    .map((h) => `${h.agent.hostname} ${h.count}`)
    .join(", ");
  const more = hosts.length > NAMED_HOSTS ? ` and ${hosts.length - NAMED_HOSTS} more` : "";
  const commands = hosts.flatMap((h) =>
    h.agent.package_manager ? [UPGRADE[h.agent.package_manager]] : [],
  );
  return {
    key: "security_updates:fleet",
    severity: "warning",
    title: `${total} security ${total === 1 ? "update" : "updates"} waiting`,
    age: oldest ? `oldest ${age(oldest, now)}` : null,
    text: `${named}${more}.`,
    commands: [...new Set(commands)].sort(),
    link: server(worst.agent),
    agentIds: hosts.map((h) => h.agent.id),
  };
}

type Counted = { agent: AgentSummary; count: number };

/** "web-1 3, web-2 1", worst first. */
function namedCounts(hosts: Counted[]): string {
  const sorted = [...hosts].sort((a, b) => b.count - a.count);
  const named = sorted
    .slice(0, NAMED_HOSTS)
    .map((h) => `${h.agent.hostname} ${h.count}`)
    .join(", ");
  return sorted.length > NAMED_HOSTS ? `${named} and ${sorted.length - NAMED_HOSTS} more` : named;
}

/**
 * One item for every host with vulnerabilities known to be exploited. Other
 * CVEs stay on the server page: the list must stay quiet to be read. It is
 * critical only when something can be updated; without a fix there is nothing
 * to run. A failed scan keeps its earlier findings, so those still count.
 */
function exploited(agents: AgentSummary[]): AttentionItem | null {
  const scanned = agents.filter(
    ({ vulnerabilities: v }) =>
      (v.status === "ok" || v.status === "error") && v.known_exploited > 0,
  );
  const fixable: Counted[] = [];
  const unfixed: Counted[] = [];
  for (const agent of scanned) {
    const { known_exploited, exploited_fixable } = agent.vulnerabilities;
    if (exploited_fixable > 0) fixable.push({ agent, count: exploited_fixable });
    const rest = known_exploited - exploited_fixable;
    if (rest > 0) unfixed.push({ agent, count: rest });
  }
  const main = fixable.length > 0 ? fixable : unfixed;
  const [worst] = [...main].sort((a, b) => b.count - a.count);
  if (!worst) return null;
  const sum = (hosts: Counted[]) => hosts.reduce((total, h) => total + h.count, 0);
  const total = sum(main);
  const noun = total === 1 ? "vulnerability" : "vulnerabilities";
  const has = total === 1 ? "has" : "have";
  const listed = `Listed by CISA as used in real attacks.`;
  let text: string;
  if (fixable.length > 0) {
    const rest = sum(unfixed);
    const more =
      rest > 0
        ? ` ${rest} more ${rest === 1 ? "has" : "have"} no fix yet (${namedCounts(unfixed)}).`
        : "";
    text = `${namedCounts(fixable)}. ${listed} Open the server for the update commands.${more}`;
  } else {
    text = `${namedCounts(unfixed)}. ${listed} There is nothing to update to yet; open the server to see which packages are affected.`;
  }
  return {
    key: "exploited_vulnerabilities:fleet",
    severity: fixable.length > 0 ? "critical" : "warning",
    title: `${total} exploited ${noun} ${has} ${fixable.length > 0 ? "a fix" : "no fix yet"}`,
    age: null,
    text,
    commands: [],
    link: server(worst.agent),
    agentIds: [...scanned]
      .sort((a, b) => b.vulnerabilities.known_exploited - a.vulnerabilities.known_exploited)
      .map((a) => a.id),
  };
}

function reboot(agent: AgentSummary, alert: AlertOut | undefined, now: number): AttentionItem {
  const reasons = (alert?.details as { reasons?: unknown } | undefined)?.reasons;
  const why = Array.isArray(reasons) && reasons.length > 0 ? `${reasons.join(", ")}. ` : "";
  return {
    key: `reboot_required:${agent.id}`,
    severity: "warning",
    title: `${agent.hostname} needs a reboot`,
    age: age(agent.reboot_required_since, now),
    text: `${why}Installed updates take effect after it: plan a reboot.`,
    commands: [],
    link: server(agent),
    agentIds: [agent.id],
  };
}

/**
 * Disk and memory of a host that is reporting; old numbers prove nothing.
 * Disk is shown while the server holds an open disk_usage alert: the server
 * owns the thresholds (DAEMON_DISK_WARN_PCT, DAEMON_DISK_CRIT_PCT) and the
 * hysteresis, so the dashboard cannot disagree with Telegram.
 */
function usage(agent: AgentSummary, diskAlert: AlertOut | undefined, now: number): AttentionItem[] {
  const m = agent.last_metrics;
  if (!m || agent.status !== "online") return [];
  const items: AttentionItem[] = [];
  const disk = usedPercent(m.disk_total_bytes, m.disk_free_bytes);
  if (disk !== null && diskAlert) {
    items.push({
      key: `disk:${agent.id}`,
      severity: diskAlert.severity,
      title: `${agent.hostname} disk at ${Math.round(disk)}%`,
      age: age(diskAlert?.opened_at, now),
      text: "A full disk stops databases and logging. Free space or grow the volume.",
      commands: ["df -h"],
      link: server(agent),
      agentIds: [agent.id],
    });
  }
  const memory = usedPercent(m.mem_total_bytes, m.mem_available_bytes);
  if (memory !== null && memory >= MEMORY_WARNING_PCT) {
    items.push({
      key: `memory:${agent.id}`,
      severity: "warning",
      title: `${agent.hostname} memory at ${Math.round(memory)}%`,
      age: null,
      text: "Little memory is left: the kernel may start killing processes.",
      commands: ["free -h"],
      link: server(agent),
      agentIds: [agent.id],
    });
  }
  return items;
}

/**
 * One item per server with new ports on every address or a public one. The
 * server owns the rule and the delay, so its open alerts decide what is
 * listed. A silent server keeps its item: its alert stays open.
 */
function newPorts(agent: AgentSummary, alerts: AlertOut[], now: number): AttentionItem | null {
  const own = alerts.filter(
    (a) =>
      a.kind === "new_listening_ports" &&
      a.resolved_at === null &&
      (a.details as { agent_id?: string }).agent_id === agent.id,
  );
  const details = own.map(
    (a) => a.details as { count?: number; ports?: { protocol: string; port: number }[] },
  );
  // An alert counts lines, one per address. A port is counted once here; of the
  // lines an alert does not list only their number is known.
  const names = [
    ...new Set(details.flatMap((d) => (d.ports ?? []).map((p) => `${p.protocol} ${p.port}`))),
  ];
  const unlisted = details.reduce((sum, d) => sum + (d.count ?? 0) - (d.ports?.length ?? 0), 0);
  const total = names.length + unlisted;
  if (total === 0) return null;
  const named = names.slice(0, NAMED_HOSTS).join(", ");
  const rest = total - Math.min(names.length, NAMED_HOSTS);
  const more = rest > 0 ? ` and ${rest} more` : "";
  const oldest = own.map((a) => a.opened_at).sort((a, b) => Date.parse(a) - Date.parse(b))[0];
  return {
    key: `new_listening_ports:${agent.id}`,
    severity: "warning",
    title: `${agent.hostname} has ${total} new listening ${total === 1 ? "port" : "ports"}`,
    age: age(oldest, now),
    text: `${named}${more}. Find out what opened ${total === 1 ? "it" : "them"}; if it is yours, mark it as expected on the server's page.`,
    commands: ["sudo ss -lntup"],
    link: server(agent),
    agentIds: [agent.id],
  };
}

function expiring(alert: AlertOut): AttentionItem | null {
  if (alert.kind !== "cert_expiring" && alert.kind !== "domain_expiring") return null;
  const d = alert.details as { url?: string; days_left?: number };
  const cert = alert.kind === "cert_expiring";
  const days = d.days_left ?? 0;
  const what = cert ? `${alert.subject} certificate` : `${alert.subject} domain`;
  const commands: string[] = [];
  if (cert && d.url) {
    commands.push(`curl -svI ${shellQuote(d.url)} 2>&1 | grep -i 'expire date'`);
  }
  if (!cert) commands.push(`whois ${shellQuote(alert.subject)}`);
  return {
    key: `${alert.kind}:${alert.subject}`,
    severity: alert.severity,
    title: days < 0 ? `${what} has expired` : `${what} expires in ${days}d`,
    age: null,
    text: cert
      ? "Visitors will see a security error. Check that renewal runs."
      : "Renew it with the registrar before it lapses.",
    commands,
    link: sites,
    agentIds: [],
  };
}

/** One item while findings exist that could not be checked against the catalog. */
function catalogMissing(agents: AgentSummary[]): AttentionItem | null {
  const unchecked = agents.filter(
    ({ vulnerabilities: v }) =>
      (v.status === "ok" || v.status === "error") && !v.kev_loaded && v.total > 0,
  );
  const [first] = unchecked;
  if (!first) return null;
  return {
    key: "kev_not_loaded:fleet",
    severity: "warning",
    title: "Exploited vulnerabilities are not known",
    age: null,
    text: `${KEV_NOT_LOADED} Check that the server can reach cisa.gov; its log says why the download fails.`,
    commands: [],
    link: server(first),
    agentIds: unchecked.map((a) => a.id),
  };
}

export function attentionItems(
  agents: AgentSummary[],
  alerts: AlertOut[],
  checks: CheckOut[],
  now: number,
): AttentionItem[] {
  const open = (kind: AlertOut["kind"], subject: string) =>
    alerts.find((a) => a.kind === kind && a.subject === subject && a.resolved_at === null);
  const items: AttentionItem[] = [];
  const insecure: { agent: AgentSummary; count: number }[] = [];
  for (const agent of agents) {
    // The host's own count wins; the alert stands in while it is unknown.
    const alerted = open("security_updates", agent.hostname)?.details as
      | { count?: number }
      | undefined;
    const count = agent.security_update_count ?? alerted?.count ?? 0;
    if (count > 0) insecure.push({ agent, count });
    if (agent.reboot_required) {
      items.push(reboot(agent, open("reboot_required", agent.hostname), now));
    }
    items.push(...usage(agent, open("disk_usage", agent.hostname), now));
    const listening = newPorts(agent, alerts, now);
    if (listening) items.push(listening);
  }
  const silent = offline(
    agents.filter((a) => a.status === "offline"),
    now,
  );
  if (silent) items.push(silent);
  const security = securityUpdates(insecure, now);
  if (security) items.push(security);
  const attacked = exploited(agents);
  if (attacked) items.push(attacked);
  const blind = catalogMissing(agents);
  if (blind) items.push(blind);
  for (const check of checks) {
    if (check.status === "down") {
      items.push(siteDown(check, open("site_down", check.name), now));
    }
  }
  for (const alert of alerts) {
    const item = alert.resolved_at === null ? expiring(alert) : null;
    if (item && !items.some((i) => i.key === item.key)) items.push(item);
  }
  const rank = (i: AttentionItem) =>
    (i.severity === "critical" ? 0 : KIND_ORDER.length) +
    KIND_ORDER.indexOf(i.key.slice(0, i.key.indexOf(":")));
  return items.sort((a, b) => rank(a) - rank(b) || a.title.localeCompare(b.title));
}
