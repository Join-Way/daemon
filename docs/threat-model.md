# Threat model

This document states what daemon can see and do on a monitored host, what an
attacker gains by compromising each part, and which gaps are known. It is
kept in step with the code: if a change alters any row below, update this file
in the same pull request.

## Parts and trust boundaries

```
 operator laptop ──(install command, public key)──► monitored host
   holds the private operator key                    daemon-agent (unprivileged)
                                                          │ outbound HTTPS only
                                                          ▼
                                      reverse proxy (TLS) ─► daemon-server ─► PostgreSQL
```

| Part | Trusted for | Not trusted for |
|---|---|---|
| Operator key (private, operator's machine) | authorizing any change to a host (signed tasks, a later module) | — |
| daemon-server + database | storing monitoring data, relaying tasks | anything that changes a host; adding or changing operator keys |
| daemon-agent process | collecting read-only data | writing operator keys; running unsigned mutating tasks |
| Network between agent and server | nothing (TLS required) | — |

## What the agent can access

The agent runs as the system user `daemon-agent` under a hardened systemd
unit. It has no capabilities. Its only writable path is
`/var/lib/daemon-agent`.

| Feature | Needs | How it is granted | Default |
|---|---|---|---|
| Metrics (`/proc`, `statfs`), OS info | nothing | — | on |
| Package inventory (`dpkg-query`, `rpm -qa`, `apk`) | nothing | — | on |
| Pending updates (`apt-get -s`, `dnf -C check-update`, `apk list --upgradable`), reboot status | nothing: reads the package manager's local metadata, never refreshes it (ADR-0005) | — | on |
| Listening ports (`/proc/net/{tcp,udp}*`, ADR-0007) | nothing | — | on |
| Port → owning process for other users' processes | `CAP_SYS_PTRACE` or root | not granted; ports are reported without owners | off |
| Users, groups (`/etc/passwd`, `/etc/group`) | nothing | — | not built yet (Дежурный) |
| System cron (`/etc/crontab`, `/etc/cron.d`, systemd timers) | nothing | — | not built yet (Дежурный) |
| Per-user crontabs | root | not granted; journald cron entries are used instead | off |
| System binary integrity (`/usr/bin`, `/usr/sbin`) | nothing (world-readable) | — | not built yet (Дежурный) |
| SSH logins, brute force, sudo use | read auth logs | journald via `systemd-journal`; Debian/Ubuntu text log via `adm` | future `watch` install profile only (not offered yet) |
| Docker / container images | Docker socket (root-equivalent) | never granted to the agent; privileged helper only | off |
| Backups (RestoreRunner) | read app data, run dumps | privileged helper, signed tasks only | off |

Notes:

- **`systemd-journal` and `adm` grant read access to all system logs**, not
  only login events. Logs can contain secrets such as tokens in URLs or
  mistyped passwords. The agent therefore parses logs on the host and sends
  only structured events (user, source IP, method, result, time). The event
  schema enforces this: there is no field that carries a raw log line.
- On RHEL, Rocky and Alma, `/var/log/secure` is `root:root 0600`, so `adm`
  grants nothing there. journald is the primary source everywhere.
- The agent reports what it can actually read (`capabilities` in each
  heartbeat). The dashboard shows, for example, "login logs: not visible", so
  a monitoring gap is visible and never silent.

### systemd hardening

The unit is printed by `deploy/install.sh --print-unit`. Measured exposure
with `systemd-analyze security daemon-agent`:

| Where | Score (0 = best, 10 = worst) |
|---|---|
| Live system (Debian 12) | **1.4 OK** |
| Offline check in CI (`--offline=true`) | 1.6, must stay ≤ 2.0 |

CI fails if the offline score rises above 2.0.

## Files on the host

| Path | Owner, mode | Written by | Contains |
|---|---|---|---|
| `/usr/local/bin/daemon-agent` | `root:root 0755` | installer | the agent |
| `/etc/daemon-agent/operator-keys.json` | `root:root 0644` | root only (`pin-key`, installer) | pinned operator public keys |
| `/var/lib/daemon-agent/state.json` | `daemon-agent 0600` | the agent | server URL, agent ID, agent token |

The agent cannot write the keys file, for two reasons. It is owned by
`root:root` and only root can write it (it holds public keys, so it is
world-readable on purpose). The unit also has `ProtectSystem=strict`, which
makes `/etc` read-only for the service even if the file mode were wrong.

## What leaves the host

On every heartbeat:

- hostname, OS name, kernel version, architecture and agent version;
- uptime, load average, CPU count, memory and disk totals and free space;
- capabilities (which data sources are readable).

On the first heartbeat, when they change and with the package list:

- listening ports: protocol, local IP address (public and internal ones) and
  port number. No process, user or remote address.

On the first heartbeat, then hourly and right after the host's package state
changes:

- the package list (name, version, architecture, and the source package and
  its version where they differ);
- pending updates: package manager, installed and candidate version,
  repository, security flag, age of the package lists, and the error text if
  they could not be read;
- whether a reboot is due, and which packages or components need it.

The agent never sends file contents, environment variables, process command
lines or raw log lines.

## What leaves the control plane

- **Telegram**, if configured: alert messages with the host or site name, the
  site URL, error texts, package names, disk usage, times, and new listening
  ports with their address when it is a public one. Anyone in that
  chat, and Telegram itself, can read them.
- **Vulnerability matching** (ADR-0006, on by default): `api.osv.dev` gets
  the distribution and release, and the names and versions of installed
  packages, then requests for single records by id. **Names of private,
  in-house packages are sent too**: the server cannot tell them from public
  ones, and a name can reveal a client or a product. It gets no hostname, IP of
  a monitored host, agent id or token. What OSV (run by Google) can learn: the
  control plane's address, and which package versions run behind it, including
  that they are unpatched. `www.cisa.gov` only serves the exploited catalog
  and is told nothing. `DAEMON_VULN_SCAN=false` makes the server send neither
  request.
- **Site checks:** requests to the sites the admin added. For domain expiry
  the domain name goes to IANA, the registry's RDAP server or a WHOIS server.

## Listening ports

The list says what the agent's process sees in its network namespace. It is a
warning aid, not intrusion detection: an attacker with root on the host can
hide a socket or forge the report, a listener open for less than ten minutes
raises nothing, and a backdoor that only connects outwards has no listening
port. The first report of a host is trusted as expected, so review it on a
host that may already be compromised. The server does not know the firewall.
Ports forwarded by NAT rules alone are not seen.

## Vulnerability data is untrusted

Package names come from monitored hosts and records come from the network.
Sizes and lengths are bounded, raw records are not stored, and advisory links
are built from the record id. The **fix command** shown on the dashboard and in
Telegram is meant to be pasted into a root shell. It is assembled by the server
from a fixed template and the installed package names, and only when every name
is a plain package name; no text from OSV is part of it. A compromised or
dishonest host can still report odd package names that pass that rule and so
appear in its own command: read a command before running it. The targets and
matches of one host are capped, so invented packages cannot make the server
use memory without bound. Findings depend on
OSV being right and complete: a missing or withheld record hides a
vulnerability, so an empty list is not proof of safety.

## The control plane's surface

`daemon-server` is one static binary in a distroless image (no shell, uid
65532, read-only root filesystem and no capabilities in the compose file).

| Endpoint | Auth | Exposes |
|---|---|---|
| `GET /healthz` | none | `{"status": "ok"}` or 503 when the database is down |
| `GET /openapi.yaml` | none | the API contract; no secrets, the same file as in the public repo |
| `GET /docs/` | none | Swagger UI, served from the binary (no CDN); `DAEMON_API_DOCS=false` turns it off. Tokens typed into "Authorize" stay in the page's memory. |
| `POST /api/v1/agents/register` | enrollment token in the body | creates an agent |
| `/api/v1/agents/heartbeat`, `/tasks` | agent token | that agent only |
| every other `/api/v1/*` | admin token | everything |
| `/` and other paths | none | the static SPA; data needs the admin token |

Every API request passes one gate before any handler. The gate reads the
operation's `security` from the embedded spec, so an operation without it is
public, and a test fails if the public set is anything but `healthz` and
`registerAgent`. Tokens are checked before the body is read; bodies are
capped (64 KiB, 16 MiB for heartbeats with a package list) and validated
against the spec. Agent tokens are compared by sha256 hash plus a
constant-time compare; only the hash is stored.

## Compromise scenarios

| Attacker controls | Gains | Cannot |
|---|---|---|
| daemon-server or its database | all monitoring data; can mark hosts offline, hide alerts, stop monitoring; can register fake agents with the enrollment token | run code on hosts; pin or rotate operator keys (keys never come from the server); forge signed tasks |
| The network path without TLS keys | nothing: agents refuse plain http to non-loopback hosts and never follow redirects | — |
| One agent token (for example from a host backup) | can send fake heartbeats for that one host | read other hosts' data; act as admin |
| The agent process on one host (an RCE in the agent) | what the `daemon-agent` user can read on that host (see the table above) | write operator keys; escalate through the helper (later: the helper verifies operator signatures itself and keeps its own replay state) |
| The operator's private key | can sign tasks for every host where it is pinned (once signed tasks exist) | — so keep it off servers, ideally on a hardware key; rotate through a `key_update` signed by another pinned key |

## Known gaps (MVP)

These are deliberate shortcuts of the first version.

- **One shared enrollment token** (`DAEMON_ENROLL_TOKEN`). Anyone who has it
  can register agents. The plan is per-project, expiring, single-use tokens.
- **One admin token** (`DAEMON_ADMIN_TOKEN`) instead of user accounts. It is
  kept in the browser's `sessionStorage`. The plan is real user auth.
- **Only wrong tokens are rate limited.** One address gets 10 wrong admin
  tokens and 10 wrong enrollment tokens, then one more every 30 seconds
  (IPv6 counts by /64). Until then every attempt from it gets a 429, the right
  token included. The counters are in memory, per server process. Agent tokens
  are not limited (32 random bytes cannot be guessed), and neither is request
  volume: use the reverse proxy for that. Someone with a larger IPv6 block (a
  /56 or /48) gets a separate limit for each /64, so the limit only slows
  guessing; a long random token is the real protection.
- **The client address comes from the last `X-Forwarded-For` entry** when the
  direct peer has a loopback or private address. The proxy must set that
  header, or all clients share one limit. People behind one shared address
  (NAT, or a proxy that does not pass on the client address) also share one
  limit, so one of them can lock the others out for a while. Someone who can reach the server
  port from a private network without the proxy can forge it.
- **TLS is terminated by the operator's reverse proxy**, not by daemon-server.
- **Site checks fetch whatever URL the admin enters**, including internal
  addresses reachable from the server (server-side request forgery by design).
  Only the admin can add checks; responses are not stored, only status code,
  latency and errors. Revisit before adding multi-user access.
- **The Telegram bot token** is stored only in the server environment. The
  Bot API URL contains the token, so the server never logs request URLs, and
  every delivery error is stored and logged with the token redacted.
- **An agent token never expires.** Re-enrolling (removing `state.json` and
  running `daemon-agent -once` with an enrollment token) creates a new
  identity. The old one stays until the admin removes it in the dashboard.
- **Losing every operator key** means re-pinning by hand on every host
  (`sudo daemon-agent pin-key …`). This is the intended price of "a
  compromised platform cannot add keys".
