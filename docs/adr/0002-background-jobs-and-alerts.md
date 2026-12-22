# ADR-0002: Background jobs, site checks and alert delivery

- Status: accepted; the job mechanics are amended by [ADR-0003](0003-go-server.md)
- Date: 2026-12-13

## Context

Milestone 2 needs work that no request triggers:

- probing client sites (HTTP status, TLS certificate expiry, domain expiry);
- noticing that an agent has stopped sending heartbeats;
- sending alerts to Telegram, even when Telegram is briefly unavailable;
- later, metric rollups and retention.

ADR-0001 rules out Redis and Celery: self-host stays at two containers, and
the task queue is PostgreSQL.

## Decision

### Jobs run inside daemon-server, coordinated through PostgreSQL

(The first version used a hand-written `scheduled_jobs` table; the Go server
uses River instead, see ADR-0003. The guarantees below are unchanged.)

- The server process runs a River client next to the HTTP server. No extra
  container is needed.
- **Periodic jobs** (enqueue due checks every 5 s, alert evaluation every
  15 s, notification delivery every 5 s, retention hourly) are River periodic
  jobs with per-period uniqueness, so several replicas never run one twice.
- **Per-item work**: due checks are claimed with
  `SELECT … FOR UPDATE SKIP LOCKED` on `checks.next_run_at`, and each becomes
  a `check_site` job on its own queue (10 workers) in the same transaction.
- Alert evaluation also takes a transaction-scoped advisory lock, so two runs
  can never open the same alert twice.
- A job that fails is logged by River. It never stops the others.

### Alerts are state, notifications are an outbox

- An alert is an open problem keyed by what it is about, for example
  `agent_offline:<agent_id>` or `site_down:<check_id>`. A partial unique index
  on `alerts(key) WHERE resolved_at IS NULL` makes opening an alert
  idempotent.
- Evaluation is level-based. Each run computes the set of current problems,
  opens the ones that are new and resolves the ones that are gone. Running it
  twice changes nothing.
- Opening or resolving an alert inserts a row into `notifications` **in the
  same transaction**. A separate job delivers pending notifications to
  Telegram and retries with backoff. A Telegram outage delays alerts but never
  loses them, and a crash between "alert opened" and "message sent" cannot
  drop the message.
- Without Telegram settings, alerts are still recorded and shown in the UI,
  and notifications are marked as skipped.

### No outage alerts for the server's own absence

A server that was stopped or suspended (a laptop asleep, a paused VM), or that
lost its database, heard from no agent in the meantime, so every
`last_seen_at` looks old. Judging them at once would send a false "offline" and,
a moment later, "back online" for each host.

- A pause of more than 45 s (three intervals) between successful evaluations,
  or no earlier evaluation at all, is such an absence. After it, no new
  `agent_offline` or `site_down` alert is opened until evaluations have run
  without a break for the offline threshold plus one interval (105 s by
  default). Alerts already open are neither resolved nor repeated, and they
  resolve as usual when the host or site is back. Other kinds are not delayed.
- A host that is really down is therefore announced at most that much later.
- Site checks are held too: a network that is still down after waking can fail
  two checks in a row.
- The history is River's completed `evaluate_alerts` jobs in `river_job`, so no
  migration is needed. Because it is in the database, restarts do not start the
  wait over (a server that restarts often still alerts, as long as it is away
  for less than 45 s each time), and replicas share it. The times are
  wall-clock: Go's monotonic clock stops during suspend on Linux. If the clock
  steps back, newer entries are ignored.

### Site checks

- A check is one URL. Each run does an HTTP GET with a timeout and does not
  follow redirects off-host. A site is **down** after 2 consecutive failures,
  so a single blip does not page anyone.
- For `https` URLs, the TLS certificate expiry is read from a TLS handshake.
  Domain expiry is read at most once a day: RDAP first (IANA bootstrap), then
  WHOIS for TLDs without RDAP (`.ru`, `.kz` and others), found through
  `whois.iana.org` referral.
- Thresholds: certificate < 14 days, domain < 30 days (configurable).
- Checks are added by the admin. The server fetches what the admin enters, so
  it can reach internal addresses. That is acceptable for a single-tenant,
  self-hosted tool and is recorded in the threat model.

## Consequences

- Still one binary plus PostgreSQL. With several server replicas, jobs and
  checks are spread across them safely.
- Jobs run in the server process with capped concurrency, so the API stays
  responsive. If that stops being true, a second process can run the same
  binary with the HTTP server off and jobs on.
- Alert delivery is at-least-once. A crash after Telegram accepted a message
  but before the row was marked sent can send the message twice, which is
  better than never.
