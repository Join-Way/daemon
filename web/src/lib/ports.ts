/** Listening ports of a server: grouping and the wording about them. */
import type { AgentPorts, ListeningPortOut, PortProtocol, PortScope } from "@/api/client";
import { formatAgo } from "@/lib/format";

/** One port as shown: the addresses of the same reach are one row. */
export type PortRow = {
  key: string;
  protocol: PortProtocol;
  port: number;
  scope: PortScope;
  addresses: string[];
  /** The addresses that are not expected yet. */
  newAddresses: string[];
  /** The earliest of the addresses. */
  firstSeen: string;
};

export type PortGroups = {
  /** On every address or a public one. */
  exposed: PortRow[];
  private: PortRow[];
  loopback: PortRow[];
};

/** Rows by reach, new ones first, then by port. */
export function groupPorts(ports: ListeningPortOut[]): PortGroups {
  const rows = new Map<string, PortRow>();
  for (const p of ports) {
    const key = `${p.protocol}/${p.port}/${p.scope}`;
    let row = rows.get(key);
    if (!row) {
      row = {
        key,
        protocol: p.protocol,
        port: p.port,
        scope: p.scope,
        addresses: [],
        newAddresses: [],
        firstSeen: p.first_seen_at,
      };
      rows.set(key, row);
    }
    row.addresses.push(p.address);
    if (p.is_new) row.newAddresses.push(p.address);
    if (Date.parse(p.first_seen_at) < Date.parse(row.firstSeen)) row.firstSeen = p.first_seen_at;
  }
  const sorted = [...rows.values()].sort(
    (a, b) =>
      Number(b.newAddresses.length > 0) - Number(a.newAddresses.length > 0) ||
      a.port - b.port ||
      a.protocol.localeCompare(b.protocol),
  );
  return {
    exposed: sorted.filter((r) => r.scope === "any" || r.scope === "public"),
    private: sorted.filter((r) => r.scope === "private"),
    loopback: sorted.filter((r) => r.scope === "loopback"),
  };
}

export function addressText(row: PortRow): string {
  return row.scope === "any" ? "all addresses" : row.addresses.join(", ");
}

const TCP: Record<number, string> = {
  21: "FTP",
  22: "SSH",
  23: "Telnet",
  25: "SMTP",
  53: "DNS",
  80: "HTTP",
  110: "POP3",
  111: "rpcbind",
  143: "IMAP",
  443: "HTTPS",
  445: "SMB",
  465: "SMTP",
  587: "SMTP",
  993: "IMAP",
  995: "POP3",
  2375: "the Docker API, unencrypted",
  2376: "the Docker API",
  3000: "a web app",
  3306: "MySQL",
  3389: "RDP",
  5432: "PostgreSQL",
  5672: "RabbitMQ",
  5900: "VNC",
  6379: "Redis",
  6443: "the Kubernetes API",
  8080: "HTTP",
  8443: "HTTPS",
  9200: "Elasticsearch",
  11211: "memcached",
  27017: "MongoDB",
};

const UDP: Record<number, string> = {
  53: "DNS",
  67: "DHCP",
  68: "DHCP",
  123: "NTP",
  161: "SNMP",
  443: "HTTP/3",
  500: "IPsec",
  546: "DHCPv6",
  1194: "OpenVPN",
  4500: "IPsec",
  5353: "mDNS",
};

/**
 * The service usually found on a port. A guess from the number alone: daemon
 * does not see which program listens.
 */
export function usualService(protocol: PortProtocol, port: number): string | null {
  return (protocol === "tcp" ? TCP : UDP)[port] ?? null;
}

/**
 * When the list was last sent. The agent reads the ports on every heartbeat and
 * sends them only when they changed or with the inventory, so an old time on a
 * reporting host does not mean an old list. reports is false when the running
 * agent does not read ports at all.
 */
export function portsSent(reportedAt: string | null, reports: boolean, now: number): string {
  if (!reportedAt) return "";
  const ago = formatAgo(reportedAt, now);
  return reports
    ? `checked with every heartbeat, sent when it changes (last ${ago})`
    : `last sent ${ago}`;
}

/**
 * Whether ports were reported once and the agent that runs now does not report
 * them, after a downgrade for example. The stored list then stays as it was.
 */
export function portsNoLongerReported(
  status: AgentPorts["status"],
  capabilities: Record<string, unknown>,
): boolean {
  return status !== "not_reported" && !("listening_ports" in capabilities);
}

export const PORTS_NOT_SEEN =
  "daemon does not see which program owns a port, what the firewall lets through, or ports forwarded by NAT rules alone (a Kubernetes NodePort, for example). UDP ports in the range the system uses for outgoing connections are left out.";
