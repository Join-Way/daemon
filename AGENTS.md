# AGENTS.md: daemon

Context for coding agents working in this repository. Read this before any task.

## What daemon is

daemon is a developer tool for agencies and studios that maintain many client projects on their own servers. It is built by Join Way (repo `join-way/daemon`). The repo is public: never put client names, domains, addresses or other private details into code, docs, commits or pull requests.

One product, three modules, built in this order:

1. **Hangar**: one dashboard for every client project. It covers server health, uptime, SSL and domain expiry, and vulnerable packages. Alerts go to Telegram. Hangar is the foundation.
2. **Дежурный ("on-call")**: security watch on each server. It matches the installed packages against new CVEs and exploits (OSV, CISA KEV). It also watches SSH logins and brute force, new users, cron, open ports and changed system binaries. It learns each server's baseline and alerts on deviations, with AI-written explanations in Russian. It starts **read-only**. Its job is to warn, not to auto-fix.
3. **RestoreRunner**: scheduled backups (restic → S3) with **automatic restore verification** in a throwaway container. Self-verifying backups are the point.

Product rule: every module adds new *task types* to the **same agent**, never a new install.

### Who it is for: single project is first-class

Two kinds of users, one product:
- **A solo developer or small team with one product** (for example one VPS running one site). This is the most common open-source user and the main source of adoption.
- **An agency with many client projects.** The paying customer later.

Rules:
- **Agency structure is optional.** Clients, projects and teams are layers on top. A fresh install with one server must work end to end without creating a "client" or "project": install the server, enroll an agent, see it on the dashboard. If a default container is needed internally, create it silently (for example a `default` project) and do not show it until a second one exists.
- **Every feature must make sense for one server.** Agency-only features (several clients, client-facing reports, roles per client) are additions; they never make the single-project flow longer.
- **Self-host docs start with the single-project case:** one server, one domain behind a reverse proxy with automatic TLS (Caddy example), Telegram alerts.
- **Docs must warn against monitoring a host from itself.** If `daemon-server` runs on the same VPS it monitors, a VPS outage also takes down the dashboard and the alerts. Recommend running the server on a separate small host, or at least pairing it with an external uptime check.
- **A public dashboard must be protected:** HTTPS only, a long random admin token (MVP), and a recommendation to also restrict access at the proxy (IP allowlist or an access gateway such as Cloudflare Access). `/docs` can be turned off with `DAEMON_API_DOCS=false`.

## Architecture

```
[ server being monitored ]                 [ daemon control plane ]
  daemon-agent (Go)  ── outbound HTTPS ──►  daemon-server (Go)  ──► PostgreSQL
  - no open ports                           - one binary, web UI embedded (go:embed)
  - no root where possible                  - Postgres-backed job queue (River)
  - polls for tasks (pull model)
```

- **Pull model.** The agent always initiates. Nothing connects *to* a monitored server: no inbound SSH and no stored SSH keys.
- **Self-host = one binary + Postgres.** `daemon-server` is a single static binary with the web UI embedded; run it directly or as one small container next to `postgres`. Do not add Redis, a separate worker, a Node server or anything else without an ADR. Every extra service makes adoption harder for the open-source project.
- **Everything is Go.** Agent and server share one language and one `protocol` module, so wire types and (later) task signing are implemented once and cannot drift between two implementations.
- **Compromised platform ≠ compromised fleet.** Tasks that change a server must be signed with an operator key that the platform never holds. The agent verifies them against a key **pinned locally at install time**. See "Operator key pinning" below. This is part of Milestone 1 even though signed tasks only arrive with RestoreRunner and Дежурный actions (later, no dates): a key pinned later would have to be pinned on every host by hand, so it must come from the install itself.

## Stack

| Part | Choice | Notes |
|---|---|---|
| Agent | Go, **stdlib only** where reasonable | Single static binary (`CGO_ENABLED=0`), Linux amd64/arm64. Reads `/proc`, `/etc/os-release`, `statfs`. Packages via `dpkg-query`, `rpm` or `apk`. Built with goreleaser, signed with cosign, ships checksums and an SBOM. |
| Server | Go, stdlib `net/http` (Go 1.22+ routing patterns), `log/slog` | Single static binary. HTTP handlers implement interfaces generated from the OpenAPI spec (oapi-codegen, strict server). Config from env, parsed with the stdlib, fail fast on startup. |
| DB access | **pgx/v5** + **sqlc** | SQL lives in `.sql` files; sqlc generates typed Go. No ORM. |
| Migrations | **goose**, SQL migrations embedded in the binary | `daemon-server migrate` runs them; the server also migrates on startup unless `DAEMON_AUTO_MIGRATE=false`. |
| Jobs | **River** (Postgres-backed queue) | Rollups, retention, URL checks, alerts. Periodic jobs instead of cron. No Redis. |
| DB | PostgreSQL | Metrics go in plain tables to start, then time partitioning. Add TimescaleDB only when the data volume needs it. |
| Web | React + Vite + TypeScript **SPA** | Built to static files and **embedded into the server binary** with `go:embed`. Not Next.js. UI uses shadcn/ui; data fetching uses TanStack Query (add when needed). Lint with Biome. |
| Contract | **Spec-first:** `api/openapi.yaml` is the source of truth | oapi-codegen generates the wire types into `protocol/` (shared by agent and server) and the server interface into `server/`; `openapi-typescript` generates web types. Never hand-edit generated files. CI fails if anything generated is stale. |
| Security data | osv-scanner / Trivy, OSV, NVD, CISA KEV | **Never write our own vulnerability scanner.** |
| Backups | restic | |
| Alerts | Telegram bot first | |

Licenses: `agent/` and `protocol/` are **Apache-2.0** (the agent must be freely auditable and embeddable, and it imports `protocol`); `server/` and `web/` are **AGPL-3.0**. Each module directory has its own LICENSE file. LICENSE files are added via GitHub's license templates. A CLA for outside contributors is required before accepting external PRs.

## Why Go for everything

Code in this repo is written mostly by AI agents and **reviewed by humans**. That changes the trade-off:
- The compiler and `go vet`/golangci-lint catch a large class of AI mistakes before anything runs (types, unused code, unchecked errors).
- Go has little magic (no decorators, metaclasses or ORM implicit behavior) and one format (`gofmt`), so reviewers can read every line and see what it does.
- One binary for the server makes self-hosting trivial, and the shared `protocol` module means the agent and server cannot disagree about wire formats or, later, signatures.
- Team speed in Python mattered when humans wrote the code; with AI writing it, reviewability and safety matter more.

## Repository layout

```
go.work           ties the three Go modules together for local development
api/openapi.yaml  THE contract (hand-maintained, source of truth)
protocol/         Go module github.com/join-way/daemon/protocol  (Apache-2.0)
  gen.go          oapi-codegen types (generated, committed)
                  later: signed task envelope, canonical encoding, ed25519 verify
agent/            Go module github.com/join-way/daemon/agent     (Apache-2.0)
  cmd/daemon-agent/
  internal/collect/   host facts, metrics, packages, pending updates, reboot status (read-only)
  internal/client/    HTTP client for the server API (uses protocol types)
  internal/state/     agent identity file (0600, atomic writes)
  internal/keys/      read-only loader for the root-owned operator keys file
  internal/agent/     enroll + heartbeat loop, refusal of unsigned mutating tasks
  internal/atomicfile/  atomic file writes shared by state and keys
server/           Go module github.com/join-way/daemon/server    (AGPL-3.0)
  cmd/daemon-server/  main: serve, migrate
  internal/api/       handlers implementing the generated strict-server interface
  internal/api/gen.go generated server interface (committed)
  internal/alerts/    alert evaluation, message texts (en/ru), Telegram delivery
  internal/auth/      token hashing, constant-time compare
  internal/checks/    site probes, TLS and domain expiry (RDAP/WHOIS)
  internal/config/    DAEMON_* env parsing, fail fast
  internal/db/        sqlc config, queries/*.sql, generated code
  internal/db/migrations/  goose SQL migrations (embedded)
  internal/inventory/ package list diffs for inventory_events
  internal/jobs/      River workers (rollups, retention, checks, alerts)
  internal/ports/     listening ports: baseline, history, address scope (ADR-0007)
  internal/updates/   "major update" heuristic (ADR-0005)
  internal/vulns/     OSV and CISA KEV clients, package targets, record rules (ADR-0006)
  internal/vulnscan/  the scan of a host and the KEV refresh, with their storage
  internal/webui/     go:embed of the built SPA (dist/ copied in at build time)
web/              React SPA                                      (AGPL-3.0)
  src/api/schema.d.ts   generated, never edit by hand
deploy/           docker-compose.yml, Dockerfile, systemd unit, install script
docs/adr/         architecture decision records
.github/workflows/
```

## API v1

`api/openapi.yaml` is the source of truth; this table is an overview. Paths are under `/api/v1`, except `/healthz`, `/openapi.yaml` and `/docs`.

| Method | Path | Auth | Purpose |
|---|---|---|---|
| POST | `/agents/register` | enrollment token in body | Returns `agent_id` + `agent_token` (shown once). |
| POST | `/agents/heartbeat` | `Bearer <agent_token>` | Host info + metrics. Package list, pending updates and reboot status on the first heartbeat, then every `inventory-interval` (default 1h) and right after the host's package state changes. Returns 204. |
| GET | `/agents/tasks` | `Bearer <agent_token>` | Returns `{"tasks": []}` for now. The contract exists now so the agent loop never changes. |
| GET | `/agents` | `Bearer <admin_token>` | Dashboard list: online/offline, latest metrics, package count, pending updates, reboot status. |
| GET | `/agents/sparklines` | `Bearer <admin_token>` | Short metric history of every agent (`range=24h` or `7d`). |
| GET, DELETE | `/agents/{agent_id}` | `Bearer <admin_token>` | One server's details with its pending updates; DELETE forgets the agent. |
| GET | `/agents/{agent_id}/packages` | `Bearer <admin_token>` | Latest package list. |
| GET | `/agents/{agent_id}/inventory-events` | `Bearer <admin_token>` | Package changes. |
| GET | `/agents/{agent_id}/metrics` | `Bearer <admin_token>` | Chart data; the server picks the tier. |
| GET | `/agents/{agent_id}/ports` | `Bearer <admin_token>` | Listening ports with their scope and which are new (ADR-0007). |
| POST | `/agents/{agent_id}/ports/accept` | `Bearer <admin_token>` | Mark a port as expected. |
| GET | `/agents/{agent_id}/vulnerabilities` | `Bearer <admin_token>` | Scan state, counts and the vulnerable source packages with fix commands (ADR-0006). |
| GET | `/agents/{agent_id}/vulnerability-findings` | `Bearer <admin_token>` | Single vulnerabilities, paged; filter by source package, fixable or exploited. |
| GET, POST | `/checks` | `Bearer <admin_token>` | List site checks; add one. |
| DELETE | `/checks/{check_id}` | `Bearer <admin_token>` | Remove a site check. |
| GET | `/alerts` | `Bearer <admin_token>` | Open alerts, or the history with `open_only=false` (newest 200). |
| GET | `/healthz` | none | |
| GET | `/openapi.yaml` | none | The embedded spec, served as-is (`go:embed` of `api/openapi.yaml`). |
| GET | `/docs` | none | Interactive API docs (Swagger UI), static assets embedded in the binary, no CDN. Can be disabled with `DAEMON_API_DOCS=false`. |

Auth rules:
- Agent tokens are random, prefixed `dmn_agt_`. Store **only the sha256 hash**. Compare secrets with `crypto/subtle.ConstantTimeCompare`.
- Enrollment token (`DAEMON_ENROLL_TOKEN`) and admin token (`DAEMON_ADMIN_TOKEN`) are env vars, min 16 chars. They are an MVP stand-in for per-project enrollment tokens and real user auth.
- Wrong admin and enrollment tokens are limited per client address (`auth.Limiter`): 10 at once, then one per 30 s, answered with 429. Agent tokens are not limited, so a blocked address never stops monitoring.
- If the agent gets a 401 on heartbeat, it **stops and asks for re-enrollment**. It never silently re-enrolls.
- Config uses the `DAEMON_` env prefix: `DATABASE_URL`, `ENROLL_TOKEN`, `ADMIN_TOKEN`, `LISTEN_ADDR` (default `:8080`), `OFFLINE_AFTER_SECONDS` (default 90), `AUTO_MIGRATE` (default true), `API_DOCS` (default true), `VULN_SCAN` (default true; false means no request to OSV or CISA). Also:
  - Telegram: `TELEGRAM_BOT_TOKEN`, `TELEGRAM_CHAT_ID`, `ALERT_LANGUAGE` (`en` or `ru`, default `en`);
  - alert thresholds: `CHECK_FAILURES_TO_DOWN` (2), `CERT_WARN_DAYS` (14), `DOMAIN_WARN_DAYS` (30), `SECURITY_UPDATE_WARN_DAYS` (3), `REBOOT_WARN_DAYS` (7), `DISK_WARN_PCT` (80), `DISK_CRIT_PCT` (90);
  - retention: see "Metrics retention", plus `RETENTION_CHECK_RESULTS_DAYS` (30) and `RETENTION_INVENTORY_DAYS` (365).
  - A new variable must also be added to `deploy/docker-compose.yml`, or compose users cannot set it.

Data model (the migrations in `server/internal/db/migrations/` are the source of truth):
- `agents`: id uuid, hostname, os, kernel, arch, agent_version, token_hash unique, created_at, last_seen_at, packages JSONB (latest inventory), packages_updated_at.
- `agents` also has `last_metrics` (JSONB), `capabilities` and the package-manager and reboot status columns, so the dashboard and liveness never scan `heartbeats`.
- `heartbeats`: agent_id FK cascade, received_at, uptime_seconds, load1, cpu_count, mem_total/available_bytes, disk_total/free_bytes. Primary key `(agent_id, received_at)`, which is ready for daily range partitioning. Raw rows are kept 7 days (see "Metrics retention").
- `metrics_5m`, `metrics_1h`: rollups with PK `(agent_id, bucket)` (ADR-0004).
- `package_updates`: pending updates, PK `(agent_id, name, arch)`; `first_seen_at` survives new reports (ADR-0005).
- `inventory_events`: packages added, removed or changed.
- `checks`, `check_results`: site checks and their history.
- `vulnerability_records` (cache of interpreted OSV records, never raw ones), `agent_vulnerabilities` (each host's findings), `kev_entries` and `kev_feed` (CISA KEV); the scan state and the stored counts are `vuln_*` columns of `agents` (ADR-0006).
- `listening_ports`: open and closed ports, PK `(agent_id, protocol, address, port)`; closed rows are deleted after 90 days. The last report's state is in the `ports_*` columns of `agents` (ADR-0007).
- `alerts` (at most one open alert per key) and `notifications` (Telegram outbox), see ADR-0002.

## Operator key pinning

Threat: an attacker who controls daemon-server (or the DB, or the TLS path) tries to make agents run commands. Rule: **the server is never a source of trust for the agent**.

- **Key:** ed25519. The operator (an agency, or one key per person) generates the keypair locally, for example with a `daemon-agent keygen` subcommand. The private key stays on the operator's machine or hardware key. **The server never stores it and never sees it.**
- **Pinning happens out-of-band, at install, as root:** the installer (or a root-only `pin-key` command) writes the public key to the **operator keys file** before the agent first contacts the server. The key travels in the same install command as the enrollment token. It is never read from any server response, and the running agent can never write it.
  - Not TOFU from the server. If the agent fetched the key from the server at enrollment, a compromised server would just hand out its own key to every new host.
  - The dashboard may *display* an install command that includes the public key for convenience. That is acceptable because the operator copies and runs it themselves, but the security property comes from the operator checking the key fingerprint, not from the server.
- **Two files, two owners.** Trust anchors and agent identity have different writers, so they never share a file:

  | File | Owner / mode | Written by | Contents |
  |---|---|---|---|
  | `/etc/daemon-agent/operator-keys.json` | `root:root`, 0644 (public keys, no secret) | installer or `pin-key`, as root | `{"version": 1, "operator_keys": [{"id": "ed25519:<fingerprint>", "pubkey": "<base64>"}]}` |
  | `/var/lib/daemon-agent/state.json` | `daemon-agent`, 0600, dir 0700 | the agent itself, atomically | `{"state_version": 1, "server": "...", "agent_id": "...", "agent_token": "..."}` |

  Why: the agent must write its token, so `state.json` has to be agent-owned. If keys lived there too, a compromised agent process could re-pin them. With the split, the agent can **read** the keys but not change them, and `/etc` is read-only for it anyway under `ProtectSystem=strict`.

  `operator_keys` is a **list**, so rotation and several operators work without a format change. A missing file or empty list is allowed until signed tasks exist and means "no mutating tasks on this host".
- **Default deny:** with no pinned key, the agent **refuses every mutating task**. Read-only collection keeps working. Installing without a key is a conscious choice to run "read-only forever on this host".
- **Changing pinned keys never goes through the server unauthenticated:**
  - Add or rotate: a `key_update` task **signed by a currently pinned key**. The unprivileged agent cannot write the keys file, so this task is applied by the privileged helper (later), which verifies the signature itself.
  - Or a local action on the host: re-run the installer, or `daemon-agent pin-key`, which needs root/sudo on that host.
  - Losing every operator key means re-pinning locally on each host. That is the intended cost of the guarantee, and the docs must say so plainly.
- **Signed task envelope (later; defined in ADR-0001 now so it does not change):** the signature covers `agent_id`, `task_id`, `kind`, `payload`, `issued_at` and `expires_at`. The agent rejects:
  - a task for another `agent_id`;
  - an expired task;
  - a `task_id` it has already executed (keep a bounded seen-set in state);
  - an unknown key id;
  - any `kind` that is mutating but unsigned.
  Signatures are made over canonical bytes (a fixed JSON canonicalization or a protobuf/CBOR envelope). Never sign "whatever JSON the server sends".
- **What stays unsigned:** read-only task kinds (collect inventory, run a scan) may be unsigned. The agent holds an explicit allowlist of such kinds; everything else requires a signature.
- **Tests (M1):** the keys file round-trips and malformed keys are rejected; a missing keys file loads as "no keys"; the agent's enroll and heartbeat paths have no code path that writes the keys file (unit test); `state.json` never contains operator keys.

## Metrics retention

Volume: one heartbeat per 30 s is 2,880 rows/day per server. At 100 servers that is ~288k rows/day and ~2M rows in 7 days. Each row is ~150 B including the index, so ~300 MB. This is fine for Postgres **if old data is dropped cheaply**.

Policy (record in ADR-0001; the numbers are configurable, the shape is not):

| Tier | Table | Resolution | Kept | Columns |
|---|---|---|---|---|
| Raw | `heartbeats` | 30 s | **7 days** | as sent |
| Rollup | `metrics_5m` | 5 min | **90 days** | avg + max of load1, mem used %, disk used %; min of disk free; sample count |
| Rollup | `metrics_1h` | 1 hour | **2 years** | same as 5 min |

Rules:
- **Liveness never reads `heartbeats`.** Online/offline comes from `agents.last_seen_at`, and the "latest metrics" for the dashboard come from a `last_metrics` column on `agents` (or a 1-row-per-agent table). The raw table exists for charts only, so retention can never break status.
- **Rollups are idempotent.** A periodic River job does `INSERT … SELECT … GROUP BY agent_id, time_bucket ON CONFLICT (agent_id, bucket) DO UPDATE`. It only processes *closed* buckets (older than bucket size + grace) and can be re-run safely. The rollup tables have a primary key on `(agent_id, bucket)`.
- **Gaps are data.** A bucket with `sample_count` far below expected means the agent was down. Charts must show the gap, not interpolate across it.
- **Retention is enforced by dropping data cheaply:**
  - **Until partitioning (M1–M2):** an hourly job deletes in batches (`DELETE … WHERE ctid IN (SELECT … LIMIT 10000)` in a loop). Never one giant `DELETE`.
  - **Partitioning (when raw > ~10M rows or deletes become noticeable):** native range partitioning of `heartbeats` by day. Retention becomes `DROP`/`DETACH` of old partitions; a job creates partitions a few days ahead. Same for `metrics_5m` (monthly). Plan the PK now: on a partitioned table it must include the partition key, so use `(agent_id, received_at)` or `(id, received_at)`, not `id` alone.
  - TimescaleDB stays optional. With it, `time_bucket`, continuous aggregates and retention policies replace these jobs one-to-one. The tiers in the table above do not change, so self-hosters without the extension get the same behavior.
- **Query routing:** the chart API picks the tier by range: ≤ 24 h → raw, ≤ 30 d → 5 min, otherwise → 1 h. The client never chooses a table.
- **Inventory is not a time series.** Packages are stored as the latest snapshot on the agent. Only changes (package added, removed or upgraded) go to a separate `inventory_events` table with its own retention (1 year). Never store a full package list per heartbeat.
- **Config:** `DAEMON_RETENTION_RAW_DAYS=7`, `DAEMON_RETENTION_5M_DAYS=90`, `DAEMON_RETENTION_1H_DAYS=730`.
- **Tests:** rollup over fixed sample data gives the exact expected avg/max/count; re-running the rollup changes nothing; the retention job removes only rows older than the cutoff; the dashboard status is unaffected when `heartbeats` is empty.

## Privilege model (goes into docs/threat-model.md)

The agent runs as the unprivileged system user `daemon-agent`. Each feature needs a specific, documented grant. **"Just run it as root" is never the answer.** If a feature truly needs root, it goes through the privileged helper described below.

| Feature | Needs | How it is granted | Default |
|---|---|---|---|
| Metrics (`/proc`, `statfs`), OS info | nothing | — | on |
| Package inventory (`dpkg-query`, `rpm -qa`, `apk`) | nothing | — | on |
| Listening ports (`/proc/net/tcp*`) | nothing | — | on |
| Port → owning process for *other users'* processes | `CAP_SYS_PTRACE` or root | **not granted**: report ports without owners | off |
| Users, groups (`/etc/passwd`, `/etc/group`) | nothing | — | on |
| System cron (`/etc/crontab`, `/etc/cron.d`, systemd timers) | nothing | — | on |
| Per-user crontabs (`/var/spool/cron/crontabs`) | root | not granted; covered via journald cron entries instead | off |
| System binary integrity (hash `/usr/bin`, `/usr/sbin`) | nothing (world-readable) | — | Дежурный |
| SSH logins / brute force, sudo use | read auth logs | journald: group `systemd-journal`; Debian/Ubuntu text log: group `adm` | Дежурный, opt-in at install |
| Docker / container image inventory | Docker socket = **root-equivalent** | **never add to `docker` group**; see helper | off |
| Backups (RestoreRunner) | read app data, run dumps | privileged helper, signed tasks only | off |

Distribution gotchas:
- **RHEL/Rocky/Alma:** `/var/log/secure` is `root:root 0600`, so the `adm` group does not help there. Use journald (`systemd-journal`) everywhere it exists and treat text logs as a fallback, not the primary source.
- **`adm` and `systemd-journal` grant read access to *all* system logs**, not only auth events. Logs can contain secrets (tokens in URLs, failed command lines). The threat model must state this plainly. The agent must parse logs **on the host** and send only structured events (user, source IP, method, result, time), never raw log lines. This is enforced by the event schema, not by convention.
- Containers or hosts without journald and without readable auth logs: Дежурный shows the "login monitoring unavailable" status. It does not fail silently and does not ask for root.

**Privileged helper (later, design recorded now):** a tiny separate binary `daemon-agent-helper`, owned by root and run via a systemd unit or a sudoers entry limited to that single binary. It:
- accepts only a **fixed allowlist of operations**, each with typed, validated arguments, such as `backup.run`, `docker.list_images`, `apt.upgrade_package`; it never runs arbitrary shell;
- executes only tasks whose **operator signature it verifies itself** against the pinned keys (see "Operator key pinning"); it does not trust the unprivileged agent;
- is small enough to audit in one sitting.
The unprivileged agent hands the task over; the helper verifies and executes it. A compromised agent process alone cannot escalate.

**Install profiles (installer flag `--profile`):**
- `hangar` (default): no extra groups.
- `watch` (later, with Дежурный): adds `systemd-journal` (and `adm` on Debian/Ubuntu). The installer **prints exactly which groups it adds and why** before doing it.
- `full`: also installs the privileged helper (later).

**systemd hardening for `daemon-agent.service` (M1):** `User=daemon-agent`, `NoNewPrivileges=yes`, `CapabilityBoundingSet=` (empty), `AmbientCapabilities=` (empty), `ProtectSystem=strict`, `ReadWritePaths=/var/lib/daemon-agent`, `ProtectHome=yes`, `PrivateTmp=yes`, `PrivateDevices=yes`, `ProtectKernelTunables=yes`, `ProtectKernelModules=yes`, `ProtectControlGroups=yes`, `RestrictSUIDSGID=yes`, `LockPersonality=yes`, `MemoryDenyWriteExecute=yes`, `RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX`, `SystemCallArchitectures=native`. The future `watch` profile will add only `SupplementaryGroups=systemd-journal adm`. Check the result with `systemd-analyze security daemon-agent`; record the score in the docs and do not let it regress.

**The agent reports its own capabilities.** Each heartbeat includes `capabilities` (for example `{"auth_logs": "journald", "port_owners": false, "helper": false}`), detected at runtime by actually trying to read, not by guessing from group names. The dashboard shows per host what daemon can and cannot see, so "this server isn't monitored for logins" is visible, not a surprise.

## Agent rules

- **Read-only by default.** Collecting data must not change the host. Any action that mutates the host belongs to a later module and needs signed tasks.
- Runs as a dedicated `daemon-agent` user under a hardened systemd unit, never as root. Each extra access is granted per feature (see "Privilege model").
- Identity is stored at `/var/lib/daemon-agent/state.json`, owned by `daemon-agent`, mode 0600, written atomically, with `state_version`. Operator keys live separately in root-owned `/etc/daemon-agent/operator-keys.json`, which the agent only reads (see "Operator key pinning"). Never merge the two.
- Flags/env: `-server`/`DAEMON_SERVER`, `-enroll-token`/`DAEMON_ENROLL_TOKEN` (first run only), `-state`, `-operator-keys` (path to the read-only keys file), `-disk`, `-interval` (30s), `-inventory-interval` (1h), `-once` (one heartbeat and exit, used to test an install), `-version` (set via `-ldflags "-X main.version=…"`).
- A missing metric source yields zero values, not a crash: a partial heartbeat beats none.
- When the server refuses a request with 422, the agent sends the basic form (ADR-0008). A new request field stays out of the allowlist in `agent/internal/client/basic.go`.
- Linux-only code (`statfs`, anything `syscall`-specific) goes behind `//go:build linux`, with a `//go:build !linux` stub so the team can build and run unit tests on **Windows** and macOS. The agent only *ships* for Linux.
- Windows dev specifics:
  - Tests that check Unix file modes (the 0600 state file) are skipped with `if runtime.GOOS == "windows" { t.Skip(...) }`, because Windows does not report Unix permissions. Do not weaken the check on Linux.
  - Default paths such as `/var/lib/daemon-agent/state.json` are Linux defaults. Tests always pass `t.TempDir()` paths; never hardcode `/` paths in tests.
  - Tests use `filepath.Join`, not string concatenation with `/`.
  - `.gitattributes` has `* text=auto eol=lf`, so shell scripts, the systemd unit and Go files keep LF on checkout on Windows. A CRLF install script fails on Linux with `/bin/bash^M: bad interpreter`.
- Put parsers in pure functions and unit-test them with real sample output (`/proc/meminfo`, `os-release`, dpkg/rpm/apk listings).

## Development process

- **Trunk-based.** `main` must always work. Branches live 1–3 days and PRs stay small. Squash-merge.
- **Conventional Commits** (`feat(agent): …`, `fix(server): …`). release-please builds the changelog and versions.
- **Every PR passes CI and gets a review.** When working solo, the author still reads their own diff before merging.
- **ADRs:** any non-obvious decision gets half a page in `docs/adr/NNNN-title.md` (context → decision → consequences). The first ADR records the pull agent, **Go for agent and server**, spec-first OpenAPI, the Postgres-only design (River queue), the SPA embedded in the server binary, the licenses, **operator key pinning with the signed-task envelope**, the **metrics retention tiers**, and the **privilege model** (unprivileged agent + allowlisted, signature-verifying helper).
- **AI writes, humans review.** Most code is generated by coding agents. A human reads every diff before merge. These paths need a careful line-by-line review, enforced with CODEOWNERS: `protocol/` (wire format, later signing), `server/internal/auth/`, `agent/internal/state/`, `agent/internal/keys/`, anything touching tokens or file permissions, `deploy/` (systemd unit, install script). Generated files (`gen.go`, sqlc output, `schema.d.ts`) are reviewed through their inputs (`openapi.yaml`, `.sql`), not line by line.
- **Agents must not "fix" tests to make them pass.** A failing security test (forged token, wrong key, expired task) means the code is wrong.
- **No secrets in git, ever.** gitleaks runs in pre-commit and CI. The repo will be opened with its full history.
- Repo docs are in **English**.
- **Dogfooding:** Join Way's own servers and projects get connected first. Each Friday, deploy to the team VPS and check what actually works.

### CI (GitHub Actions)

- **agent:** gofmt, `go vet`, golangci-lint, `go test ./...` on `ubuntu-latest` **and `windows-latest`**, build linux/amd64 + arm64 with `CGO_ENABLED=0`, plus `GOOS=windows` and `GOOS=darwin` build checks so the `!linux` stubs never break.
- **server:** gofmt, `go vet`, golangci-lint (with gosec, errcheck, staticcheck), `go test ./...` **against a Postgres service** (`TEST_DATABASE_URL`, with `DAEMON_REQUIRE_DB=1` so DB tests can never be silently skipped in CI), goose up → down → up on a fresh database, `sqlc vet`.
- **web:** `npm ci`, `biome check`, `npm run build` (includes `tsc`). The build output is copied into `server/internal/webui/dist` for the release build.
- **contract:** validate `api/openapi.yaml`, rerun oapi-codegen, sqlc generate and openapi-typescript, then fail on `git diff`.
- **e2e:** start the `daemon-server` binary and Postgres, run `daemon-agent -once` against them, and assert the agent shows up in `GET /agents`. This is the most valuable test, so keep it green.
- **gitleaks.**

## Gotchas already found

- **Tests use real Postgres only, never SQLite.** Partitioning, `ON CONFLICT` rollups, JSONB and River are Postgres-specific. Locally: `TEST_DATABASE_URL` pointing at Docker Desktop or a native Postgres (works on Windows). DB tests skip with a clear message when it is unset, except in CI (`DAEMON_REQUIRE_DB=1`). Each test gets its own schema or database so tests can run in parallel.
- **`go:embed` cannot reach outside the module directory.** The SPA is built in `web/` and copied into `server/internal/webui/dist/` before `go build`. Commit a placeholder `dist/index.html` ("UI not built, run `make web`") so `go build` and `go test` work without Node.
- **SPA fallback:** the embedded file server must return `index.html` for unknown non-`/api/` paths, or deep links break once client-side routing exists. `/api/*` 404s must stay JSON 404s.
- **Timestamps:** store `timestamptz`, use `time.Time` in UTC everywhere, map with pgx's `pgtype.Timestamptz` via sqlc overrides. Never store local time.
- gosec may flag the public `dmn_agt_` token prefix as a hardcoded credential. It is not a secret; suppress it with `//nolint:gosec // public prefix` and a reason.
- oapi-codegen strict server: return typed responses (`RegisterAgent201JSONResponse` etc.); never write to `http.ResponseWriter` directly in handlers, or the contract and the code drift apart.
- Validation limits from the spec (max string length, max packages per heartbeat) must also be enforced server-side with `http.MaxBytesReader` on request bodies; generated types do not limit body size.
- `apk list --installed` lines look like `name-with-dashes-1.2.5-r0 arch {origin} (license) [installed]`. The version is the **last two** dash-separated parts of the first field.
- rpm prints `(none)` for missing fields. Skip those lines.

## Roadmap

**Status on 2026-12-22:** the code of Milestones 1 and 2 is finished, and we are in "After M2". At the owner's request, **Дежурный v1 started** on 2026-12-22 with CVE matching (OSV and CISA KEV, ADR-0006) and listening ports (ADR-0007), which are done; the rest of Дежурный and RestoreRunner are not started. daemon has **not been deployed anywhere yet**, so the two steps that need a real server are open: M1 step 6 and "Connect all Join Way projects" in M2. Dogfooding is planned for later. Until then, treat behavior on real hosts as unproven.

Built beyond the M1–M2 plan: pending package updates and reboot status (ADR-0005), a page per server, the "what needs attention" list, disk usage alerts, alert history, light and dark themes.

Known gaps: partitioning of `heartbeats` (not needed at this volume), a real team handle in `.github/CODEOWNERS`, and the rest of "Before going public".

> **Current focus: Hangar (Milestones 1–2 and polishing them), plus Дежурный's CVE matching (ADR-0006) and listening ports (ADR-0007), which are built.** The other parts of Дежурный and all of RestoreRunner have **no dates** and are not being worked on. Do not implement their features (log reading, activity baselines, task execution, the privileged helper, backups) unless a task explicitly asks for it.
>
> The only things from later modules that are done now are **cheap decisions that would be expensive to change later**: the root-owned operator keys file and the install-time pinning, the `heartbeats` primary key, the `capabilities` field, the `/agents/tasks` endpoint returning an empty list, and the ADR text. These are contract and schema choices, not features. Their sections in this file describe the *future* design so that Hangar code does not block it.

**Milestone 1: agent → server → screen** (code done, step 6 open)

The Python server was never deployed and never held real data, so there is **nothing to migrate**: no database adoption code, no SQLAlchemy-style URLs, no upgrade docs. The API contract (paths, JSON field names, status codes, the `dmn_agt_` token format, sha256 token hashes) stays exactly as defined in `api/openapi.yaml` because it is the contract, not for backward compatibility. The repo contains no Python: tooling and tests are Go (plus Node for `web/`).

1. Monorepo skeleton (`go.work`, three modules), CI, pre-commit, CODEOWNERS, ADR-0001.
2. Contract + server: `api/openapi.yaml` for register / heartbeat / tasks / list / healthz, generated `protocol` types and server interface, handlers, sqlc queries, first goose migration, tests on real Postgres.
3. Agent: enroll, heartbeat loop, package inventory, agent-owned `state.json` (with `state_version`), read-only loading of the root-owned operator keys file, `keygen` and root-only `pin-key`, `-once`, `capabilities` self-report in the heartbeat.
4. Web: admin-token login, server table (status, OS, load, memory %, disk %, packages, agent version), auto-refresh.
5. `deploy/`: docker-compose (server + postgres; the Dockerfile builds web with Node, embeds it, builds a static `daemon-server` with `CGO_ENABLED=0` and ships it on a distroless `nonroot` image; the server runs migrations on startup), goreleaser config that releases both binaries, hardened systemd unit (`systemd-analyze security` score in the docs), install script with a `--profile` flag where only `hangar` exists for now (no extra groups), and `docs/threat-model.md` with the privilege table.
6. **Open:** deploy to the team VPS and enroll the VPS itself.

**Milestone 2: first real value** (code done, the last item open)
- Agentless checks by URL: uptime, SSL expiry, domain expiry (RDAP/WHOIS).
- Telegram alerts (offline agent, site down, cert/domain expiring).
- Rollup tables, rollup + retention jobs, server charts with tier routing.
- **Open:** connect all Join Way projects.

**After M2 (now): keep improving Hangar** based on what the team actually uses day to day. Move on to the next module only when Hangar is something the team would not give up.

**Дежурный v1, read-only** (started; the first two items are done)
- Done: match inventory against OSV/KEV (the server calls the OSV API itself, ADR-0006). Alerts only on exploited CVEs with a fix, with the fix command.
- Done: listening ports per server, with a warning for a new one that listens on every address or a public one (ADR-0007).
- Later, no dates: higher priority for internet-exposed services.
- Activity monitoring, baseline and deviation alerts. AI summaries. The main goal is a low false-positive rate.

**Later, no dates: RestoreRunner + monetization**
- Task queue, signed tasks (verified against keys pinned since M1, so no re-enrollment), restic backups and automated restore checks.

**Done means:** daemon pings the team in Telegram about a real problem before a client notices it, and nobody had to go looking.

## Before going public

Done: LICENSE files, the threat-model doc, signed releases, README with a quick start, CONTRIBUTING.md, SECURITY.md (reports go through GitHub Security Advisories), Dependabot.

Still to do: a demo GIF in the README, CLA, a response SLA in SECURITY.md, turn on private vulnerability reporting in the repository settings (GitHub offers it for public repositories only). Pick a searchable name: "daemon" is the working name.
