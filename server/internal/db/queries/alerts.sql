-- name: ListOfflineAgents :many
-- Agents that were seen at least once and not since the cutoff.
SELECT id, hostname, last_seen_at FROM agents
WHERE last_seen_at IS NOT NULL AND last_seen_at < $1
ORDER BY id;

-- name: LockAlertEvaluation :exec
-- Serializes alert evaluation across replicas for the rest of the transaction.
SELECT pg_advisory_xact_lock(hashtext('daemon.evaluate_alerts'));

-- name: ListOpenAlerts :many
SELECT * FROM alerts WHERE resolved_at IS NULL ORDER BY id;

-- name: OpenAlert :one
INSERT INTO alerts (key, kind, severity, subject, details, opened_at)
VALUES ($1, $2, $3, $4, $5, $6)
RETURNING id;

-- name: UpdateOpenAlert :exec
UPDATE alerts SET severity = $2, subject = $3, details = $4 WHERE id = $1;

-- name: ResolveAlert :exec
UPDATE alerts SET resolved_at = $2 WHERE id = $1;

-- name: DeleteAlertsByKey :exec
DELETE FROM alerts WHERE key = ANY(@keys::text[]);

-- name: DeleteAlertsByPrefix :exec
-- For alerts with a variable last key part, such as one per source package.
DELETE FROM alerts WHERE starts_with(key, @prefix);

-- name: ListAlerts :many
SELECT * FROM alerts
WHERE NOT @open_only::boolean OR resolved_at IS NULL
ORDER BY opened_at DESC, id DESC
LIMIT 200;

-- name: QueueNotification :exec
INSERT INTO notifications (alert_id, event, created_at, next_attempt_at)
VALUES ($1, $2, $3, $3);

-- name: ListDueNotificationHeads :many
-- The oldest unsent notification of every alert key that has a due one. A key
-- is delivered through its head only, so that its messages stay in order.
SELECT h.id FROM (
    SELECT DISTINCT ON (a.key) n.id,
           bool_or(n.next_attempt_at <= @now::timestamptz) OVER (PARTITION BY a.key) AS due
    FROM notifications n
    JOIN alerts a ON a.id = n.alert_id
    WHERE n.sent_at IS NULL
    ORDER BY a.key, n.id
) h
WHERE h.due
ORDER BY h.id
LIMIT @max_keys;

-- name: LockNotification :one
-- Held while the head of a key is being sent: nobody else can send for it.
SELECT id FROM notifications
WHERE id = $1 AND sent_at IS NULL
FOR UPDATE SKIP LOCKED;

-- name: ListUnsentForKey :many
-- Everything unsent under the key of the given notification, oldest first. One
-- statement, so the alert and its notifications agree with each other.
SELECT sqlc.embed(n), sqlc.embed(a)
FROM notifications n
JOIN alerts a ON a.id = n.alert_id
WHERE n.sent_at IS NULL AND a.key = (
    SELECT k.key FROM notifications h JOIN alerts k ON k.id = h.alert_id WHERE h.id = $1
)
ORDER BY n.id;

-- name: PostponeNotifications :exec
UPDATE notifications SET next_attempt_at = @next_attempt_at
WHERE id = ANY(@ids::bigint[]);

-- name: PostponeAllNotifications :exec
UPDATE notifications SET next_attempt_at = greatest(next_attempt_at, @until::timestamptz)
WHERE sent_at IS NULL;

-- name: SkipDueNotifications :execrows
-- For a server without Telegram.
UPDATE notifications SET sent_at = @now, skipped = true
WHERE sent_at IS NULL AND next_attempt_at <= @now;

-- name: MarkNotificationSent :exec
UPDATE notifications
SET sent_at = $2, skipped = $3, attempts = attempts + CASE WHEN $3 THEN 0 ELSE 1 END
WHERE id = $1;

-- name: MarkNotificationFailed :exec
UPDATE notifications
SET attempts = $2, next_attempt_at = $3, last_error = $4
WHERE id = $1;

-- name: ListSecurityUpdateBacklog :many
-- Agents with security updates pending since before the cutoff: how many,
-- since when, and the first few package names.
SELECT a.id, a.hostname,
       count(*)::integer AS pending,
       min(u.first_seen_at)::timestamptz AS oldest,
       (array_agg(u.name ORDER BY u.first_seen_at, u.name))[1:5]::text[] AS sample
FROM agents a
JOIN package_updates u ON u.agent_id = a.id
WHERE u.security AND u.first_seen_at < $1
GROUP BY a.id, a.hostname
ORDER BY a.id;

-- name: ListPendingReboots :many
-- Agents that have needed a reboot since before the cutoff.
SELECT id, hostname, reboot_required_since, reboot_reasons FROM agents
WHERE reboot_required AND reboot_required_since < $1
ORDER BY id;

-- name: ListAgentDiskUsage :many
-- Latest reported disk totals of every agent whose metrics carry both disk
-- fields. The server writes last_metrics from a typed struct, so the values
-- are always integers; total = 0 is filtered by the caller.
SELECT id, hostname, last_seen_at,
       (last_metrics->>'disk_total_bytes')::bigint AS disk_total_bytes,
       (last_metrics->>'disk_free_bytes')::bigint AS disk_free_bytes
FROM agents
WHERE last_metrics ? 'disk_total_bytes' AND last_metrics ? 'disk_free_bytes'
ORDER BY id;
