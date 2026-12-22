-- Retention deletes in small batches (ctid + LIMIT), never one giant DELETE.
-- One query per table: no table names are ever built from strings.

-- name: DeleteHeartbeatsBefore :execrows
DELETE FROM heartbeats WHERE ctid IN (
    SELECT h.ctid FROM heartbeats h WHERE h.received_at < @cutoff LIMIT @batch
);

-- name: DeleteCheckResultsBefore :execrows
DELETE FROM check_results WHERE ctid IN (
    SELECT r.ctid FROM check_results r WHERE r.checked_at < @cutoff LIMIT @batch
);

-- name: DeleteMetrics5mBefore :execrows
DELETE FROM metrics_5m WHERE ctid IN (
    SELECT m.ctid FROM metrics_5m m WHERE m.bucket < @cutoff LIMIT @batch
);

-- name: DeleteMetrics1hBefore :execrows
DELETE FROM metrics_1h WHERE ctid IN (
    SELECT m.ctid FROM metrics_1h m WHERE m.bucket < @cutoff LIMIT @batch
);

-- name: DeleteInventoryEventsBefore :execrows
DELETE FROM inventory_events WHERE ctid IN (
    SELECT e.ctid FROM inventory_events e WHERE e.occurred_at < @cutoff LIMIT @batch
);

-- name: DeleteClosedPortsBefore :execrows
DELETE FROM listening_ports WHERE ctid IN (
    SELECT p.ctid FROM listening_ports p WHERE p.closed_at < @cutoff::timestamptz LIMIT @batch
);
