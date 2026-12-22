-- name: CreateAgent :one
INSERT INTO agents (hostname, os, kernel, arch, agent_version, token_hash)
VALUES ($1, $2, $3, $4, $5, $6)
RETURNING id;

-- name: GetAgentByTokenHash :one
SELECT id, token_hash FROM agents WHERE token_hash = $1;

-- name: LockAgentPackages :one
-- Locks the agent row for the inventory diff of one heartbeat.
SELECT packages FROM agents WHERE id = $1 FOR UPDATE;

-- name: RecordHeartbeat :exec
-- The CTE holds the values before the update: a new kernel or OS version makes
-- the host due for a vulnerability scan.
WITH before AS (
    SELECT b.id, b.kernel, b.os_id, b.os_version_id FROM agents b WHERE b.id = $1 FOR UPDATE
)
UPDATE agents a
SET hostname = $2, os = $3, kernel = $4, arch = $5, agent_version = $6,
    last_seen_at = $7, last_metrics = $8, capabilities = $9,
    os_id = sqlc.narg('os_id'), os_version_id = sqlc.narg('os_version_id'),
    -- Set by a heartbeat with a ports report, in this write rather than its own.
    ports_reported_at = COALESCE(sqlc.narg('ports_reported_at'), a.ports_reported_at),
    vuln_input_rev = a.vuln_input_rev + CASE
        WHEN (before.kernel, before.os_id, before.os_version_id) IS DISTINCT FROM
             ($4::varchar, sqlc.narg('os_id')::varchar, sqlc.narg('os_version_id')::varchar) THEN 1 ELSE 0 END
FROM before
WHERE a.id = before.id;

-- name: SetAgentPackages :exec
UPDATE agents
SET packages = $2, package_count = $3, packages_updated_at = $4,
    vuln_input_rev = vuln_input_rev + CASE WHEN @changed::boolean THEN 1 ELSE 0 END
WHERE id = $1;

-- name: InsertHeartbeat :exec
INSERT INTO heartbeats (agent_id, received_at, uptime_seconds, load1, cpu_count,
                        mem_total_bytes, mem_available_bytes, disk_total_bytes, disk_free_bytes)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
ON CONFLICT (agent_id, received_at) DO NOTHING;

-- name: InsertInventoryEvents :copyfrom
INSERT INTO inventory_events (agent_id, occurred_at, action, name, arch, old_version, new_version)
VALUES ($1, $2, $3, $4, $5, $6, $7);

-- name: ListAgents :many
-- Every agent, or only the one with id when it is given. Never selects
-- packages: the dashboard needs only the counts.
SELECT a.id, a.hostname, a.os, a.kernel, a.arch, a.agent_version, a.created_at, a.last_seen_at,
       a.last_metrics, a.capabilities, a.package_count, a.packages_updated_at,
       a.updates_listed_at, a.reboot_required, a.reboot_required_since, a.package_manager,
       a.os_id, a.os_version_id, a.vuln_scanned_at, a.vuln_error, a.vuln_uncovered, a.vuln_kernel_checked,
       EXISTS (SELECT 1 FROM kev_feed) AS kev_loaded,
       a.vuln_total, a.vuln_critical, a.vuln_high, a.vuln_known_exploited, a.vuln_fixable, a.vuln_exploited_fixable,
       o.first_seen_at AS oldest_security_at,
       coalesce(u.total, 0)::integer AS update_count,
       coalesce(u.security, 0)::integer AS security_update_count,
       coalesce(u.major, 0)::integer AS major_update_count,
       coalesce(u.security_known, 0)::integer AS security_known_count
FROM agents a
LEFT JOIN (
    SELECT agent_id, count(*) AS total,
           count(*) FILTER (WHERE security) AS security,
           count(*) FILTER (WHERE major) AS major,
           count(*) FILTER (WHERE security IS NOT NULL) AS security_known
    FROM package_updates
    GROUP BY agent_id
) u ON u.agent_id = a.id
-- The longest-waiting security update, joined as a table row rather than
-- min() so that sqlc knows the column can be NULL.
LEFT JOIN package_updates o ON o.agent_id = a.id AND (o.name, o.arch) = (
    SELECT p.name, p.arch
    FROM package_updates p
    WHERE p.agent_id = a.id AND p.security
    ORDER BY p.first_seen_at, p.name, p.arch
    LIMIT 1
)
WHERE sqlc.narg('id')::uuid IS NULL OR a.id = sqlc.narg('id')::uuid
ORDER BY a.hostname, a.id;

-- name: DeleteAgent :execrows
DELETE FROM agents WHERE id = $1;

-- name: AgentExists :one
SELECT EXISTS (SELECT 1 FROM agents WHERE id = $1);

-- name: ListAgentIDs :many
-- In the order of ListAgents.
SELECT id FROM agents ORDER BY hostname, id;
