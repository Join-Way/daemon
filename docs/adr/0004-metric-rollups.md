# ADR-0004: Metric rollups and chart tiers

- Status: accepted
- Date: 2026-12-14

## Context

AGENTS.md ("Metrics retention") fixes the tiers: raw `heartbeats` for 7 days,
`metrics_5m` for 90 days, `metrics_1h` for 2 years, rollups idempotent,
closed buckets only, gaps shown as gaps, the chart API picks the tier. This
ADR records how the rollups are built, which the policy leaves open.

## Decision

- **Both tiers are built from raw heartbeats**, not 1 h from 5 min. Raw rows
  live 7 days and the job runs every 5 minutes, so the hour is always still
  there in raw form; averages are then exact, with no weighting by sample
  count.
- **Buckets are aligned to the Unix epoch in UTC** (`date_bin` in SQL,
  `time.Truncate` in Go, which agree because the zero `time.Time` is a whole
  number of days before the epoch). This needs PostgreSQL 14 or newer; the
  compose file ships 17.
- **Closed buckets only:** a bucket is rolled up once it ended more than one
  minute ago (`RollupGrace`), so a heartbeat whose transaction commits late
  still lands in its bucket.
- **Watermark = the newest bucket already written.** Each run starts there
  (rewriting that bucket changes nothing) or, on the first run, at the oldest
  heartbeat, and walks forward in 6-hour chunks. A server that was down
  catches up on its next run, as long as raw rows are still within their
  retention. There is no separate state table to drift.
- **Percentages skip unreadable samples.** A heartbeat with `mem_total_bytes
  = 0` (the agent could not read `/proc/meminfo`) does not count as 100 %
  used; a bucket where no sample had the value stores NULL.
- **One query per tier**, never a table name built from a string, the same
  rule as the retention queries.
- **Retention** deletes in batches of 10,000 by `ctid` per table:
  `heartbeats` (7 d), `metrics_5m` (90 d), `metrics_1h` (730 d),
  `check_results` (30 d), `inventory_events` (365 d). `heartbeats` gets an
  index on `received_at` because rollups and retention select by time across
  every agent.

## Consequences

- If the server is down for longer than the raw retention, the retention job
  on startup may delete raw rows before the rollup job reaches them, and
  those hours are missing from the 5 min and 1 h tiers. Charts show them as a
  gap, which is what they were.
- Moving to partitioned `heartbeats` later changes only retention (drop
  partitions); the rollup queries stay as they are.
