-- Listening ports (ADR-0007).

-- name: GetPortsState :one
SELECT ports_reported_at, ports_listed_at, ports_error, ports_truncated, ports_hash
FROM agents WHERE id = $1;

-- name: SetPortsError :exec
-- The stored list stays; only why it could not be read is recorded.
UPDATE agents SET ports_error = @error::text WHERE id = @id;

-- name: SetPortsListed :exec
UPDATE agents
SET ports_listed_at = @listed_at, ports_error = NULL, ports_truncated = @truncated, ports_hash = sqlc.narg('hash')
WHERE id = @id;

-- name: ListPortRows :many
SELECT * FROM listening_ports WHERE agent_id = $1;

-- name: ListOpenPorts :many
SELECT * FROM listening_ports
WHERE agent_id = $1 AND closed_at IS NULL
ORDER BY port, protocol, address;

-- name: InsertPorts :copyfrom
INSERT INTO listening_ports (agent_id, protocol, address, port, first_seen_at, opened_at, accepted_at)
VALUES ($1, $2, $3, $4, $5, $6, $7);

-- name: ClosePorts :batchexec
UPDATE listening_ports SET closed_at = $5
WHERE agent_id = $1 AND protocol = $2 AND address = $3 AND port = $4;

-- name: ReopenPorts :batchexec
UPDATE listening_ports SET closed_at = NULL, opened_at = $5
WHERE agent_id = $1 AND protocol = $2 AND address = $3 AND port = $4;

-- name: DeletePorts :batchexec
DELETE FROM listening_ports
WHERE agent_id = $1 AND protocol = $2 AND address = $3 AND port = $4;

-- name: AcceptPort :execrows
UPDATE listening_ports SET accepted_at = COALESCE(accepted_at, @accepted_at)
WHERE agent_id = @agent_id AND protocol = @protocol AND address = @address AND port = @port;

-- name: ListUnexpectedPorts :many
-- Ports that are open, not expected and have been open since before the
-- cutoff, by host and by when they opened.
SELECT agent_id, protocol, address, port, opened_at FROM listening_ports
WHERE closed_at IS NULL AND accepted_at IS NULL AND opened_at <= @cutoff
ORDER BY agent_id, opened_at, port, protocol, address;

-- name: ListPortHosts :many
-- Every host that ever reported its ports.
SELECT id, hostname, last_seen_at, (ports_error IS NOT NULL)::boolean AS unreadable FROM agents
WHERE ports_reported_at IS NOT NULL;
