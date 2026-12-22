-- Listening ports of each host (ADR-0007).

-- +goose Up
ALTER TABLE agents
    -- The last report, successful or not, and the last successful one. Null
    -- ports_listed_at means the host has no baseline yet.
    ADD COLUMN ports_reported_at timestamptz,
    ADD COLUMN ports_listed_at   timestamptz,
    ADD COLUMN ports_error       text,
    ADD COLUMN ports_truncated   boolean NOT NULL DEFAULT false,
    -- A digest of the list that is stored, so that an unchanged report writes
    -- nothing.
    ADD COLUMN ports_hash        bytea;

-- A closed port is kept, so that one that comes back after a service restart
-- is still known and accepted.
CREATE TABLE listening_ports (
    agent_id      uuid        NOT NULL REFERENCES agents (id) ON DELETE CASCADE,
    protocol      text        NOT NULL CHECK (protocol IN ('tcp', 'udp')),
    address       text        NOT NULL,
    port          integer     NOT NULL CHECK (port BETWEEN 1 AND 65535),
    first_seen_at timestamptz NOT NULL,
    -- When it was last opened; closed_at is null while it listens.
    opened_at     timestamptz NOT NULL,
    closed_at     timestamptz,
    -- When it became expected: in the baseline or by the admin.
    accepted_at   timestamptz,
    PRIMARY KEY (agent_id, protocol, address, port)
);
CREATE INDEX ix_listening_ports_closed_at ON listening_ports (closed_at) WHERE closed_at IS NOT NULL;

-- +goose Down
DROP TABLE listening_ports;
ALTER TABLE agents
    DROP COLUMN ports_reported_at,
    DROP COLUMN ports_listed_at,
    DROP COLUMN ports_error,
    DROP COLUMN ports_truncated,
    DROP COLUMN ports_hash;
