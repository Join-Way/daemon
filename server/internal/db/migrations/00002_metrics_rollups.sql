-- Metric rollups for charts (ADR-0004): 5-minute and 1-hour buckets built
-- from heartbeats by an idempotent job. Percentages are 0-100 and NULL when
-- the agent could not read the source (total = 0) for the whole bucket.

-- +goose Up
CREATE TABLE metrics_5m (
    agent_id            uuid        NOT NULL REFERENCES agents (id) ON DELETE CASCADE,
    bucket              timestamptz NOT NULL,
    sample_count        integer     NOT NULL,
    load1_avg           double precision NOT NULL,
    load1_max           double precision NOT NULL,
    mem_used_pct_avg    double precision,
    mem_used_pct_max    double precision,
    disk_used_pct_avg   double precision,
    disk_used_pct_max   double precision,
    disk_free_min_bytes bigint,
    PRIMARY KEY (agent_id, bucket)
);
CREATE INDEX ix_metrics_5m_bucket ON metrics_5m (bucket);

CREATE TABLE metrics_1h (
    agent_id            uuid        NOT NULL REFERENCES agents (id) ON DELETE CASCADE,
    bucket              timestamptz NOT NULL,
    sample_count        integer     NOT NULL,
    load1_avg           double precision NOT NULL,
    load1_max           double precision NOT NULL,
    mem_used_pct_avg    double precision,
    mem_used_pct_max    double precision,
    disk_used_pct_avg   double precision,
    disk_used_pct_max   double precision,
    disk_free_min_bytes bigint,
    PRIMARY KEY (agent_id, bucket)
);
CREATE INDEX ix_metrics_1h_bucket ON metrics_1h (bucket);

-- Rollups and retention select heartbeats by time across every agent.
CREATE INDEX ix_heartbeats_received_at ON heartbeats (received_at);

-- +goose Down
DROP INDEX ix_heartbeats_received_at;
DROP TABLE metrics_1h;
DROP TABLE metrics_5m;
