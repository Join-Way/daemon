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
| Listening ports (`/proc/net/tcp*`) | nothing | — | on (Дежурный) |
| Port → owning process for other users' processes | `CAP_SYS_PTRACE` or root | not granted; ports are reported without owners | off |
| Users, groups (`/etc/passwd`, `/etc/group`) | nothing | — | on (Дежурный) |
| System cron (`/etc/crontab`, `/etc/cron.d`, systemd timers) | nothing | — | on (Дежурный) |
| Per-user crontabs | root | not granted; journald cron entries are used instead | off |
| System binary integrity (`/usr/bin`, `/usr/sbin`) | nothing (world-readable) | — | Дежурный |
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

Hourly: the package list (name, version, architecture).

The agent never sends file contents, environment variables, process command
lines or raw log lines.

## Compromise scenarios

| Attacker controls | Gains | Cannot |
|---|---|---|
| daemon-server or its database | all monitoring data; can mark hosts offline, hide alerts, stop monitoring; can register fake agents with the enrollment token | run code on hosts; pin or rotate operator keys (keys never come from the server); forge signed tasks |
| The network path without TLS keys | nothing: agents refuse plain http to non-loopback hosts and never follow redirects | — |
| One agent token (for example from a host backup) | can send fake heartbeats for that one host | read other hosts' data; act as admin |
| The agent process on one host (an RCE in the agent) | what the `daemon-agent` user can read on that host (see the table above) | write operator keys; escalate through the helper (later: the helper verifies operator signatures itself and keeps its own replay state) |
| The operator's private key | can sign tasks for every host where it is pinned (once signed tasks exist) | — so keep it off servers, ideally on a hardware key; rotate through a `key_update` signed by another pinned key |

## Known gaps (MVP)

These are deliberate shortcuts in Milestone 1. Each one has a planned fix.

- **One shared enrollment token** (`DAEMON_ENROLL_TOKEN`). Anyone who has it
  can register agents. The plan is per-project, expiring, single-use tokens.
- **One admin token** (`DAEMON_ADMIN_TOKEN`) instead of user accounts. It is
  kept in the browser's `sessionStorage`. The plan is real user auth.
- **No rate limiting** on registration or login. Put the server behind a
  reverse proxy that limits request rates.
- **TLS is terminated by the operator's reverse proxy**, not by daemon-server.
- **Site checks fetch whatever URL the admin enters**, including internal
  addresses reachable from the server (server-side request forgery by design).
  Only the admin can add checks; responses are not stored, only status code,
  latency and errors. Revisit before adding multi-user access.
- **The Telegram bot token** is stored only in the server environment. httpx
  request logging is lowered to WARNING because the Bot API URL contains the
  token, and delivery errors are stored with the token redacted.
- **An agent token never expires.** Re-enrolling (removing `state.json` and
  running `daemon-agent -once` with an enrollment token) creates a new
  identity, and the old row has to be removed by hand for now.
- **Losing every operator key** means re-pinning by hand on every host
  (`sudo daemon-agent pin-key …`). This is the intended price of "a
  compromised platform cannot add keys".
