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
UPDATE agents
SET hostname = $2, os = $3, kernel = $4, arch = $5, agent_version = $6,
    last_seen_at = $7, last_metrics = $8, capabilities = $9
WHERE id = $1;

-- name: SetAgentPackages :exec
UPDATE agents
SET packages = $2, package_count = $3, packages_updated_at = $4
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
-- Never selects packages: the dashboard needs only the count.
SELECT id, hostname, os, kernel, arch, agent_version, created_at, last_seen_at,
       last_metrics, capabilities, package_count, packages_updated_at
FROM agents
ORDER BY hostname, id;

-- name: DeleteAgent :execrows
DELETE FROM agents WHERE id = $1;

-- name: AgentExists :one
SELECT EXISTS (SELECT 1 FROM agents WHERE id = $1);
