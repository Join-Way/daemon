# ADR-0007: Listening ports

- Status: accepted
- Date: 2026-12-22

## Context

A new listening port is an early sign of a service nobody meant to expose, or
of a backdoor. The second slice of Дежурный shows each server's ports and
warns about new ones, without new privileges: the owning process of another
user's socket needs `CAP_SYS_PTRACE`, so ports have no owner.

## Decision

**Agent.** `/proc/net/{tcp,tcp6,udp,udp6}`: TCP in the listening state, and
unconnected UDP except ports inside `ip_local_port_range`, which are mostly
clients. TCP is never left out. At most 2000 entries (`truncated`). Read on
every heartbeat; sent with the first one, on change, with each inventory and
after a failed send. An unreadable table is an error, not an empty list.

**Server.** The first successful report of a host is its baseline, accepted
silently. A closed port is kept (90 days), so an accepted one that comes back
is not new. At most 4000 rows per host: closed ports are forgotten to make
room, never-accepted and longest-closed first; if that is not enough, new
ports are not stored and the list is marked truncated. A truncated report
closes nothing. An unchanged report writes nothing. Scope (loopback, private,
any, public) comes from the address alone.

**Alerts.** A warning when a port with scope any or public, not accepted, has
been open for 10 minutes. The ports of a host that opened in the same report
share one alert, keyed by that time, so a later port is announced too. It
resolves when they are closed or accepted. While a host is offline or cannot
read its ports, its port alerts neither open nor resolve.

## Consequences

- **Upgrade the server before the agents:** an older server answers 422 to
  the new heartbeat field, and the agent sends basic heartbeats without the
  ports (ADR-0008).
- A service on a random TCP port (some RPC daemons, `docker run -P`) is new
  after every restart. A UDP service inside the local port range (WireGuard's
  51820) is not seen.
- A port that was never accepted alerts again each time it reopens. Accepting
  on an offline host closes its alert only when the host is back.
- Not seen: the owner, the firewall, and forwarding done by NAT rules alone
  (Kubernetes NodePort). Ports published by Docker 27, 28 and 29 show up with
  and without its userland proxy, because `docker-proxy` or `dockerd` holds a
  listening socket (checked 2026-12-22).
