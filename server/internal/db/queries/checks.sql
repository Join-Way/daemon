-- name: CreateCheck :one
INSERT INTO checks (name, url, interval_seconds)
VALUES ($1, $2, $3)
RETURNING *;

-- name: ListChecks :many
SELECT * FROM checks ORDER BY name, id;

-- name: CheckUptimes :many
-- Share of successful probes since $1, 0-100, for checks that have results.
SELECT check_id, (100.0 * avg(CASE WHEN ok THEN 1.0 ELSE 0.0 END))::double precision AS uptime
FROM check_results
WHERE checked_at >= $1
GROUP BY check_id;

-- name: ListAllChecks :many
SELECT * FROM checks ORDER BY id;

-- name: DeleteCheck :execrows
DELETE FROM checks WHERE id = $1;

-- name: ClaimDueChecks :many
-- Claims up to $1 due checks and pushes their next run forward in one
-- statement. SKIP LOCKED lets several server replicas claim in parallel
-- without ever claiming the same check twice.
WITH due AS (
    SELECT id FROM checks
    WHERE next_run_at <= now()
    ORDER BY next_run_at
    LIMIT $1
    FOR UPDATE SKIP LOCKED
)
UPDATE checks c
SET next_run_at = now() + make_interval(secs => c.interval_seconds)
FROM due
WHERE c.id = due.id
RETURNING c.id;

-- name: GetCheck :one
SELECT * FROM checks WHERE id = $1;

-- name: LockCheck :one
SELECT status, consecutive_failures FROM checks WHERE id = $1 FOR UPDATE;

-- name: RecordCheckRun :exec
UPDATE checks
SET status = $2, consecutive_failures = $3, last_checked_at = $4,
    last_http_status = $5, last_latency_ms = $6, last_error = $7
WHERE id = $1;

-- name: RecordCertResult :exec
-- A failed lookup (NULL expiry) keeps the last known date and records the error.
UPDATE checks
SET cert_expires_at = coalesce(sqlc.narg(cert_expires_at), cert_expires_at),
    cert_error = sqlc.narg(cert_error), cert_checked_at = @cert_checked_at
WHERE id = @id;

-- name: RecordDomainResult :exec
-- A failed lookup (NULL expiry) keeps the last known date and records the error.
UPDATE checks
SET domain = @domain,
    domain_expires_at = coalesce(sqlc.narg(domain_expires_at), domain_expires_at),
    domain_error = sqlc.narg(domain_error), domain_checked_at = @domain_checked_at
WHERE id = @id;

-- name: InsertCheckResult :exec
INSERT INTO check_results (check_id, checked_at, ok, http_status, latency_ms, error)
VALUES ($1, $2, $3, $4, $5, $6)
ON CONFLICT (check_id, checked_at) DO NOTHING;
