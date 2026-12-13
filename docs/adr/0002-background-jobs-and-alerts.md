# ADR-0002: Background jobs, site checks and alert delivery

- Status: accepted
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

- The server process starts a scheduler loop in its lifespan
  (`DAEMON_JOBS_ENABLED`, default on). No extra container is needed.
- **Periodic jobs** (alert evaluation, notification delivery, retention) have
  a row in `scheduled_jobs (name, next_run_at, …)`. A replica runs a job only
  if it wins `UPDATE scheduled_jobs SET next_run_at = now() + interval WHERE
  name = :name AND next_run_at <= now() RETURNING name`. That statement is
  atomic, so several server replicas never run the same job twice, and the
  schedule survives restarts.
- **Per-item work** (each site check) is claimed with
  `SELECT … FOR UPDATE SKIP LOCKED` on `checks.next_run_at`. Probes run
  concurrently with a cap on parallelism.
- A job that throws is logged and recorded in `scheduled_jobs.last_error`.
  It never stops the loop.

We do not take on procrastinate or another queue library yet. These two SQL
patterns cover Milestone 2 in under 200 lines. We will reconsider when
agent-facing tasks (RestoreRunner) need retries, priorities and dead-lettering.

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

- Still two containers. With several server replicas, jobs and checks are
  spread across them safely.
- Jobs share the server's event loop. Probes are async and capped, so the API
  stays responsive. If that stops being true, a second process can run the
  same image with the HTTP server off and jobs on.
- Alert delivery is at-least-once. A crash after Telegram accepted a message
  but before the row was marked sent can send the message twice, which is
  better than never.
