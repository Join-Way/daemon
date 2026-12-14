-- Pending package updates and reboot status (ADR-0005).

-- +goose Up
ALTER TABLE agents
    ADD COLUMN package_manager       varchar(32),
    -- Last report, successful or not, and the last successful one.
    ADD COLUMN updates_checked_at    timestamptz,
    ADD COLUMN updates_listed_at     timestamptz,
    ADD COLUMN updates_error         text,
    ADD COLUMN package_metadata_at   timestamptz,
    ADD COLUMN reboot_required       boolean,
    ADD COLUMN reboot_reasons        jsonb,
    ADD COLUMN reboot_required_since timestamptz;

-- The latest successful list. A report replaces the rows of its agent but
-- keeps first_seen_at for packages that still have an update.
CREATE TABLE package_updates (
    agent_id          uuid         NOT NULL REFERENCES agents (id) ON DELETE CASCADE,
    name              varchar(512) NOT NULL,
    arch              varchar(32)  NOT NULL,
    current_version   varchar(256),
    candidate_version varchar(256) NOT NULL,
    origin            varchar(256) NOT NULL,
    security          boolean,
    major             boolean      NOT NULL,
    first_seen_at     timestamptz  NOT NULL,
    PRIMARY KEY (agent_id, name, arch)
);

-- +goose Down
DROP TABLE package_updates;
ALTER TABLE agents
    DROP COLUMN package_manager,
    DROP COLUMN updates_checked_at,
    DROP COLUMN updates_listed_at,
    DROP COLUMN updates_error,
    DROP COLUMN package_metadata_at,
    DROP COLUMN reboot_required,
    DROP COLUMN reboot_reasons,
    DROP COLUMN reboot_required_since;
