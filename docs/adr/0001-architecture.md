# ADR-0001: Core architecture, trust model and data retention

- Status: accepted; section 2 amended by [ADR-0003](0003-go-server.md)
- Date: 2026-12-12

## Context

daemon monitors, and later backs up and patches, many client servers run by an
agency. It will be open source and self-hosted. That gives three hard
constraints:

1. Self-hosting must stay trivial, or nobody adopts it.
2. The control plane is the most attractive target. If it is breached, the
   attacker must not get code execution on every monitored server.
3. Metrics arrive every 30 s from every host, forever. Storage must not grow
   without bound, and retention must never affect liveness.

## Decision

### 1. Pull agent, no inbound access

A single static Go binary (`daemon-agent`) runs on each host and always
initiates the connection to `daemon-server` over HTTPS. Hosts expose no ports.
The platform never stores SSH keys and never connects to a host.

Every later module (Дежурный, RestoreRunner) adds task kinds to the same agent
loop (`GET /api/v1/agents/tasks`), so there is never a second install.

### 2. One server binary + PostgreSQL, everything in Go

(Originally FastAPI; replaced by Go in [ADR-0003](0003-go-server.md).)

- `daemon-server` is one static Go binary: stdlib `net/http`, pgx/v5 and
  sqlc for the database, goose for migrations (embedded, run on startup).
- The job queue is PostgreSQL, through River. There is no Redis and no
  separate worker.
- The web UI is a React + Vite SPA, built to static files and embedded in the
  server binary with `go:embed`. There is no Node server at runtime.
- The HTTP contract is spec-first: `api/openapi.yaml` is written by hand.
  oapi-codegen generates the shared wire types (`protocol/`) and the server
  interface, openapi-typescript generates the web types. CI fails if
  anything generated is stale.

Adding a service needs a new ADR.

### 3. Licenses

- `agent/` and `protocol/`: Apache-2.0, so the agent can be embedded and
  audited without friction (it imports `protocol`).
- `server/`, `web/`: AGPL-3.0, so hosted forks share their changes.
- Outside contributions require a CLA.

### 4. Operator key pinning and the signed-task envelope

**The server is never a source of trust for the agent.**

- Operators hold ed25519 keypairs (`daemon-agent keygen`). The private key
  never reaches the server.
- Public keys are pinned on each host at install time by root
  (`daemon-agent pin-key`, or the installer's `--operator-key`). They are
  stored in `/etc/daemon-agent/operator-keys.json`, owned by
  `root:root` with mode `0644` (public keys need integrity, not secrecy). The
  agent reads this file but cannot write it, and systemd's
  `ProtectSystem=strict` enforces that as well.
- Agent identity (`agent_id`, token, replay state) lives separately in
  `/var/lib/daemon-agent/state.json`, owned by `daemon-agent` with mode `0600`.
- No pinned key means the host is read-only for good: every mutating task is
  refused. Read-only task kinds are on an explicit allowlist. Everything else
  requires a valid signature.
- Rotation happens through a `key_update` signed by a currently pinned key, or
  locally as root. Losing every operator key means re-pinning on each host by
  hand. That is the intended cost.

Envelope (implemented with the first mutating task kind, fixed now):

- The operator tool serializes the envelope once and signs **those bytes**.
  The server relays `{envelope_b64, key_id, sig_b64}` untouched. The verifier
  checks the signature before it parses anything. There is no JSON
  canonicalization.
- The signed fields are `agent_id`, `task_id` or `policy_id`, `kind`,
  `payload`, `issued_at` and `expires_at`.
- There are two shapes. A `task` runs once, expires soon and is
  replay-protected by `task_id`. A `policy` is a standing, time-limited
  permission for recurring work (for example nightly `backup.run`), executed
  by the host on its own schedule.
- The agent rejects a wrong `agent_id`, an expired envelope, a replayed
  `task_id`, an unknown key id, and an unsigned mutating kind.

### 5. Privilege model

- The agent runs as the unprivileged user `daemon-agent` under a hardened
  systemd unit (no capabilities, `NoNewPrivileges`, `ProtectSystem=strict`, …).
- Each extra access is granted per feature and documented in
  `docs/threat-model.md`. Auth logs are read through the `systemd-journal`
  group (plus `adm` on Debian/Ubuntu) and only in an opt-in `watch` install
  profile that arrives with Дежурный; today the installer offers only `hangar`.
  Logs are parsed on the host, and only structured events leave it.
- Root-requiring work (backups, Docker inventory, patching) goes through a
  separate, tiny `daemon-agent-helper`. It has a fixed allowlist of typed
  operations, verifies operator signatures itself, and keeps its own replay
  state. It never runs arbitrary shell. A compromised agent process cannot
  escalate through it.
- The agent reports its effective capabilities in each heartbeat, detected by
  actually trying to read each source.

### 6. Metrics retention tiers

| Tier | Table | Resolution | Default retention |
|---|---|---|---|
| Raw | `heartbeats` | 30 s | 7 days |
| Rollup | `metrics_5m` | 5 min | 90 days |
| Rollup | `metrics_1h` | 1 h | 730 days |

- Liveness and "latest metrics" come from `agents.last_seen_at` and
  `agents.last_metrics`. They never come from `heartbeats`.
- `heartbeats` has the primary key `(agent_id, received_at)`, so it can be
  range-partitioned by day without a schema change.
- Rollups are idempotent upserts over closed buckets only. Missing samples
  are shown as gaps, not interpolated.
- Until partitioning, retention runs as nightly batched deletes. After it,
  retention means dropping old partitions. TimescaleDB is optional and maps
  onto the same tiers.
- Package inventory is a snapshot on the agent row plus an `inventory_events`
  change log. It is never stored per heartbeat.
- The retention periods are configurable (`DAEMON_RETENTION_*_DAYS`). The
  shape is not.

## Consequences

- Self-host is one binary plus PostgreSQL (`docker compose up` runs both).
- A breached control plane can read monitoring data and stop monitoring. It
  cannot run code on hosts that have pinned keys, and it cannot add keys.
- Operators must manage a signing key. Losing it costs a manual re-pin on
  every host, and the docs must say so plainly.
- Some data is unavailable without extra grants (other users' port owners,
  per-user crontabs). The dashboard shows these gaps per host.
- Signed policies add a second envelope shape now, so that RestoreRunner
  does not force a format change later.
