-- Vulnerability matching against OSV and CISA KEV (ADR-0006).

-- +goose Up

-- What OSV records say about a package, interpreted. A cache: the raw records
-- are large and are never stored. package_name is the name OSV was asked about.
CREATE TABLE vulnerability_records (
    osv_id          text        NOT NULL,
    ecosystem       text        NOT NULL,
    package_name    text        NOT NULL,
    modified        timestamptz NOT NULL,
    -- vulns.RulesVersion when interpreted; older rows are fetched again.
    rules_version   integer     NOT NULL,
    cve_ids         text[]      NOT NULL,
    summary         text        NOT NULL,
    severity        text        NOT NULL CHECK (severity IN ('critical', 'high', 'medium', 'low', 'unknown')),
    cvss_score      double precision,
    fixed_version   text,
    -- Not a finding: withdrawn, unimportant in Debian, or without a CVE.
    dropped         boolean     NOT NULL,
    known_exploited boolean     NOT NULL DEFAULT false,
    kev_added_at    timestamptz,
    -- Last fetched or used by a scan; unused records are deleted after 90 days.
    fetched_at      timestamptz NOT NULL,
    PRIMARY KEY (osv_id, ecosystem, package_name)
);
CREATE INDEX ix_vulnerability_records_fetched_at ON vulnerability_records (fetched_at);

-- The findings of each host's last successful scan.
CREATE TABLE agent_vulnerabilities (
    agent_id          uuid        NOT NULL REFERENCES agents (id) ON DELETE CASCADE,
    source_name       text        NOT NULL,
    osv_id            text        NOT NULL,
    -- With osv_id, the key of the record in vulnerability_records.
    ecosystem         text        NOT NULL,
    package_name      text        NOT NULL,
    installed_version text        NOT NULL,
    packages          text[]      NOT NULL,
    -- The fix is in another module stream than this host has (ADR-0006). It
    -- depends on the installed version, so it cannot be on the shared record.
    fix_unreachable   boolean     NOT NULL DEFAULT false,
    -- Catalog entries that do not apply to this source package.
    kev_ignored       text[]      NOT NULL DEFAULT '{}',
    first_seen_at     timestamptz NOT NULL,
    PRIMARY KEY (agent_id, source_name, osv_id)
);
CREATE INDEX ix_agent_vulnerabilities_record
    ON agent_vulnerabilities (osv_id, ecosystem, package_name);

-- The CISA Known Exploited Vulnerabilities catalog, and when it was read.
CREATE TABLE kev_entries (
    cve        text    PRIMARY KEY,
    date_added timestamptz,
    name       text    NOT NULL,
    ransomware boolean NOT NULL
);
CREATE TABLE kev_feed (
    id         boolean     PRIMARY KEY DEFAULT true CHECK (id),
    updated_at timestamptz NOT NULL
);

-- The findings as they are shown, counted and alerted on: each host's rows
-- with what the cached record says, adjusted for that host.
CREATE VIEW agent_findings AS
SELECT v.agent_id, v.source_name, v.osv_id, v.installed_version, v.packages, v.first_seen_at,
       r.cve_ids, r.summary, r.severity, r.cvss_score,
       CASE WHEN v.fix_unreachable THEN NULL ELSE r.fixed_version END AS fixed_version,
       v.kev_ignored, k.exploited AS known_exploited,
       CASE WHEN k.exploited THEN r.kev_added_at END AS kev_added_at
FROM agent_vulnerabilities v
JOIN vulnerability_records r ON r.osv_id = v.osv_id AND r.ecosystem = v.ecosystem
    AND r.package_name = v.package_name AND NOT r.dropped
CROSS JOIN LATERAL (
    SELECT r.known_exploited AND (cardinality(v.kev_ignored) = 0 OR EXISTS (
        SELECT 1 FROM kev_entries e
        WHERE e.cve = ANY(r.cve_ids) AND e.cve <> ALL(v.kev_ignored))) AS exploited
) k;

ALTER TABLE agents
    ADD COLUMN os_id                  varchar(64),
    ADD COLUMN os_version_id          varchar(64),
    -- Goes up when the inventory, the running kernel or the OS version
    -- changes; a host whose value was not attempted yet is due for a scan.
    ADD COLUMN vuln_input_rev         bigint  NOT NULL DEFAULT 0,
    ADD COLUMN vuln_attempted_rev     bigint,
    ADD COLUMN vuln_attempted_at      timestamptz,
    ADD COLUMN vuln_scanned_at        timestamptz,
    ADD COLUMN vuln_next_scan_at      timestamptz,
    ADD COLUMN vuln_failures          integer NOT NULL DEFAULT 0,
    ADD COLUMN vuln_error             text,
    -- The ecosystem of the last successful scan, and an ecosystem the last
    -- scan found the data does not cover.
    ADD COLUMN vuln_ecosystem         text,
    ADD COLUMN vuln_uncovered         text,
    -- The last successful scan matched a package to the running kernel.
    ADD COLUMN vuln_kernel_checked    boolean NOT NULL DEFAULT false,
    -- Counts of the findings, so that the fleet list does not aggregate them.
    ADD COLUMN vuln_total             integer NOT NULL DEFAULT 0,
    ADD COLUMN vuln_critical          integer NOT NULL DEFAULT 0,
    ADD COLUMN vuln_high              integer NOT NULL DEFAULT 0,
    ADD COLUMN vuln_known_exploited   integer NOT NULL DEFAULT 0,
    ADD COLUMN vuln_fixable           integer NOT NULL DEFAULT 0,
    ADD COLUMN vuln_exploited_fixable integer NOT NULL DEFAULT 0;

-- +goose Down
ALTER TABLE agents
    DROP COLUMN os_id,
    DROP COLUMN os_version_id,
    DROP COLUMN vuln_input_rev,
    DROP COLUMN vuln_attempted_rev,
    DROP COLUMN vuln_attempted_at,
    DROP COLUMN vuln_scanned_at,
    DROP COLUMN vuln_next_scan_at,
    DROP COLUMN vuln_failures,
    DROP COLUMN vuln_error,
    DROP COLUMN vuln_ecosystem,
    DROP COLUMN vuln_uncovered,
    DROP COLUMN vuln_kernel_checked,
    DROP COLUMN vuln_total,
    DROP COLUMN vuln_critical,
    DROP COLUMN vuln_high,
    DROP COLUMN vuln_known_exploited,
    DROP COLUMN vuln_fixable,
    DROP COLUMN vuln_exploited_fixable;
DROP VIEW agent_findings;
DROP TABLE kev_feed;
DROP TABLE kev_entries;
DROP TABLE agent_vulnerabilities;
DROP TABLE vulnerability_records;
