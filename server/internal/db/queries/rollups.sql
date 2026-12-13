-- Metric rollups (ADR-0004). One query per tier: no table names are ever
-- built from strings. Each query rebuilds the buckets in [from, to) from raw
-- heartbeats and overwrites what is there, so a re-run changes nothing.
-- Buckets are aligned to the Unix epoch in UTC.

-- name: RollupMetrics5m :execrows
INSERT INTO metrics_5m (agent_id, bucket, sample_count, load1_avg, load1_max,
                        mem_used_pct_avg, mem_used_pct_max, disk_used_pct_avg, disk_used_pct_max,
                        disk_free_min_bytes)
SELECT s.agent_id,
       date_bin('5 minutes', s.received_at, TIMESTAMPTZ '1970-01-01 00:00:00+00') AS bucket,
       count(*)::integer,
       avg(s.load1), max(s.load1),
       avg(s.mem_pct), max(s.mem_pct), avg(s.disk_pct), max(s.disk_pct),
       min(s.disk_free_bytes) FILTER (WHERE s.disk_total_bytes > 0)
FROM (
    SELECT h.agent_id, h.received_at, h.load1, h.disk_free_bytes, h.disk_total_bytes,
           CASE WHEN h.mem_total_bytes > 0
                THEN 100.0 * (h.mem_total_bytes - h.mem_available_bytes) / h.mem_total_bytes END AS mem_pct,
           CASE WHEN h.disk_total_bytes > 0
                THEN 100.0 * (h.disk_total_bytes - h.disk_free_bytes) / h.disk_total_bytes END AS disk_pct
    FROM heartbeats h
    WHERE h.received_at >= @from_time AND h.received_at < @to_time
) s
GROUP BY s.agent_id, 2
ON CONFLICT (agent_id, bucket) DO UPDATE SET
    sample_count = EXCLUDED.sample_count,
    load1_avg = EXCLUDED.load1_avg, load1_max = EXCLUDED.load1_max,
    mem_used_pct_avg = EXCLUDED.mem_used_pct_avg, mem_used_pct_max = EXCLUDED.mem_used_pct_max,
    disk_used_pct_avg = EXCLUDED.disk_used_pct_avg, disk_used_pct_max = EXCLUDED.disk_used_pct_max,
    disk_free_min_bytes = EXCLUDED.disk_free_min_bytes;

-- name: RollupMetrics1h :execrows
INSERT INTO metrics_1h (agent_id, bucket, sample_count, load1_avg, load1_max,
                        mem_used_pct_avg, mem_used_pct_max, disk_used_pct_avg, disk_used_pct_max,
                        disk_free_min_bytes)
SELECT s.agent_id,
       date_bin('1 hour', s.received_at, TIMESTAMPTZ '1970-01-01 00:00:00+00') AS bucket,
       count(*)::integer,
       avg(s.load1), max(s.load1),
       avg(s.mem_pct), max(s.mem_pct), avg(s.disk_pct), max(s.disk_pct),
       min(s.disk_free_bytes) FILTER (WHERE s.disk_total_bytes > 0)
FROM (
    SELECT h.agent_id, h.received_at, h.load1, h.disk_free_bytes, h.disk_total_bytes,
           CASE WHEN h.mem_total_bytes > 0
                THEN 100.0 * (h.mem_total_bytes - h.mem_available_bytes) / h.mem_total_bytes END AS mem_pct,
           CASE WHEN h.disk_total_bytes > 0
                THEN 100.0 * (h.disk_total_bytes - h.disk_free_bytes) / h.disk_total_bytes END AS disk_pct
    FROM heartbeats h
    WHERE h.received_at >= @from_time AND h.received_at < @to_time
) s
GROUP BY s.agent_id, 2
ON CONFLICT (agent_id, bucket) DO UPDATE SET
    sample_count = EXCLUDED.sample_count,
    load1_avg = EXCLUDED.load1_avg, load1_max = EXCLUDED.load1_max,
    mem_used_pct_avg = EXCLUDED.mem_used_pct_avg, mem_used_pct_max = EXCLUDED.mem_used_pct_max,
    disk_used_pct_avg = EXCLUDED.disk_used_pct_avg, disk_used_pct_max = EXCLUDED.disk_used_pct_max,
    disk_free_min_bytes = EXCLUDED.disk_free_min_bytes;

-- name: LatestMetrics5mBucket :one
-- The rollup watermark: the newest bucket written so far (no rows when none).
SELECT bucket FROM metrics_5m ORDER BY bucket DESC LIMIT 1;

-- name: LatestMetrics1hBucket :one
-- The rollup watermark: the newest bucket written so far (no rows when none).
SELECT bucket FROM metrics_1h ORDER BY bucket DESC LIMIT 1;

-- name: OldestHeartbeat :one
-- Where the first rollup starts (no rows when there are no heartbeats).
SELECT received_at FROM heartbeats ORDER BY received_at LIMIT 1;

-- name: ListHeartbeatsSince :many
-- Raw points of one agent for the chart API, oldest first.
SELECT received_at, load1, mem_total_bytes, mem_available_bytes, disk_total_bytes, disk_free_bytes
FROM heartbeats
WHERE agent_id = $1 AND received_at >= @since
ORDER BY received_at;

-- name: ListMetrics5mSince :many
SELECT * FROM metrics_5m WHERE agent_id = $1 AND bucket >= @since ORDER BY bucket;

-- name: ListMetrics1hSince :many
SELECT * FROM metrics_1h WHERE agent_id = $1 AND bucket >= @since ORDER BY bucket;
