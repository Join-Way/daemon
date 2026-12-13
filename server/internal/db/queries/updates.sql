-- Pending package updates and reboot status (ADR-0005).

-- name: ListUpdateFirstSeen :many
-- Read before a report replaces the list, to keep first_seen_at.
SELECT name, arch, first_seen_at FROM package_updates WHERE agent_id = $1;

-- name: DeleteAgentUpdates :exec
DELETE FROM package_updates WHERE agent_id = $1;

-- name: InsertPackageUpdates :copyfrom
INSERT INTO package_updates (agent_id, name, arch, current_version, candidate_version, origin, security, major, first_seen_at)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9);

-- name: RecordUpdateReport :exec
-- A failed check (error set) keeps the previous list and its listed_at.
-- reboot_required_since is set when the reboot state turns true and
-- cleared when it is false or unknown.
UPDATE agents SET
    package_manager       = @manager,
    updates_checked_at    = @checked_at,
    updates_listed_at     = CASE WHEN sqlc.narg('error')::text IS NULL THEN @checked_at ELSE updates_listed_at END,
    updates_error         = sqlc.narg('error')::text,
    package_metadata_at   = sqlc.narg('metadata_at')::timestamptz,
    reboot_required       = sqlc.narg('reboot_required')::boolean,
    reboot_reasons        = @reboot_reasons,
    reboot_required_since = CASE WHEN sqlc.narg('reboot_required')::boolean
                                 THEN COALESCE(reboot_required_since, @checked_at) END
WHERE id = @id;

-- name: GetAgentUpdateStatus :one
SELECT package_manager, updates_checked_at, updates_listed_at, updates_error, package_metadata_at,
       reboot_required, reboot_reasons, reboot_required_since
FROM agents WHERE id = $1;

-- name: ListPackageUpdates :many
-- Security updates first, then by name.
SELECT * FROM package_updates
WHERE agent_id = $1
ORDER BY security IS NOT TRUE, name, arch;

-- name: GetAgentPackages :one
SELECT packages, packages_updated_at FROM agents WHERE id = $1;

-- name: ListInventoryEvents :many
SELECT occurred_at, action, name, arch, old_version, new_version
FROM inventory_events
WHERE agent_id = $1
ORDER BY occurred_at DESC, id DESC
LIMIT $2;
