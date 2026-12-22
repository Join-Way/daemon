-- Vulnerability matching (ADR-0006).

-- name: TryLockVulnScan :one
-- One scan at a time for the whole server, across replicas. A session lock: it
-- is released when the connection ends, so a crash leaves nothing behind. The
-- schema is part of the key so that separate installations (and tests) in one
-- database do not block each other.
SELECT pg_try_advisory_lock(hashtext('daemon.vuln_scan:' || current_schema()));

-- name: LockVulnData :exec
-- Serializes the writers of findings, records and counts (a scan's saves and a
-- KEV refresh) for the rest of the transaction.
SELECT pg_advisory_xact_lock(hashtext('daemon.vuln_data:' || current_schema()));

-- name: NextDueVulnAgent :one
-- A host is due when its inputs changed since the last attempt (or it was
-- never attempted), or its next scan time has come. A host without os_id is an
-- old agent: it cannot be scanned.
SELECT id, hostname, os_id, os_version_id, kernel, packages, vuln_input_rev, vuln_failures,
       vuln_scanned_at, vuln_ecosystem, vuln_attempted_at, vuln_attempted_rev, vuln_next_scan_at, vuln_error
FROM agents
WHERE packages IS NOT NULL AND os_id IS NOT NULL AND os_id <> ''
  AND ((vuln_failures = 0 AND vuln_attempted_rev IS DISTINCT FROM vuln_input_rev
        AND (vuln_attempted_at IS NULL OR vuln_attempted_at <= sqlc.arg('rescan_before')::timestamptz))
       OR vuln_next_scan_at <= sqlc.arg('now')::timestamptz::timestamptz)
ORDER BY vuln_next_scan_at NULLS FIRST, id
LIMIT 1;

-- name: LockVulnAgent :one
SELECT id FROM agents WHERE id = $1 FOR UPDATE;

-- name: RecordVulnScanSuccess :exec
UPDATE agents
SET vuln_scanned_at = sqlc.narg('scanned_at'), vuln_attempted_at = @attempted_at,
    vuln_attempted_rev = @attempted_rev, vuln_next_scan_at = @next_scan_at,
    vuln_failures = 0, vuln_error = NULL,
    vuln_ecosystem = sqlc.narg('ecosystem'), vuln_uncovered = sqlc.narg('uncovered'),
    vuln_kernel_checked = @kernel_checked
WHERE id = @id;

-- name: StartVulnScan :exec
-- Counts an attempt before it is made. A second attempt in a row that never
-- reported back says so.
UPDATE agents
SET vuln_attempted_at = @attempted_at, vuln_attempted_rev = @attempted_rev,
    vuln_next_scan_at = @next_scan_at, vuln_failures = vuln_failures + 1,
    vuln_error = CASE WHEN vuln_failures > 0 AND vuln_error IS NULL
                      THEN 'the last scan did not finish' ELSE vuln_error END
WHERE id = @id;

-- name: UndoVulnScanStart :exec
-- For a scan the shutting-down server gave up on.
UPDATE agents
SET vuln_attempted_at = sqlc.narg('attempted_at'), vuln_attempted_rev = sqlc.narg('attempted_rev'),
    vuln_next_scan_at = sqlc.narg('next_scan_at'), vuln_failures = @failures,
    vuln_error = sqlc.narg('error')
WHERE id = @id;

-- name: RecordVulnScanFailure :exec
-- The findings and counts of the last success stay.
UPDATE agents
SET vuln_attempted_at = @attempted_at, vuln_attempted_rev = @attempted_rev,
    vuln_next_scan_at = @next_scan_at, vuln_error = @error
WHERE id = @id;

-- name: ListVulnRecordStates :many
SELECT osv_id, package_name, modified, rules_version, dropped, fixed_version
FROM vulnerability_records
WHERE ecosystem = @ecosystem AND osv_id = ANY(@osv_ids::text[]);

-- name: TouchVulnRecords :exec
-- Keeps cached records that a scan relies on from being collected.
UPDATE vulnerability_records
SET fetched_at = @now
WHERE ecosystem = @ecosystem AND osv_id = ANY(@osv_ids::text[]) AND fetched_at < @stale_before;

-- name: UpsertVulnRecord :batchexec
INSERT INTO vulnerability_records (osv_id, ecosystem, package_name, modified, rules_version,
    cve_ids, summary, severity, cvss_score, fixed_version, dropped, fetched_at, known_exploited, kev_added_at)
SELECT @osv_id, @ecosystem, @package_name, @modified, @rules_version,
    @cve_ids::text[], @summary, @severity, sqlc.narg('cvss_score'), sqlc.narg('fixed_version'), @dropped, @fetched_at,
    count(k.cve) > 0, min(k.date_added)
FROM kev_entries k
WHERE k.cve = ANY(@cve_ids::text[])
ON CONFLICT (osv_id, ecosystem, package_name) DO UPDATE SET
    modified = excluded.modified, rules_version = excluded.rules_version, cve_ids = excluded.cve_ids,
    summary = excluded.summary, severity = excluded.severity, cvss_score = excluded.cvss_score,
    fixed_version = excluded.fixed_version, dropped = excluded.dropped, fetched_at = excluded.fetched_at,
    known_exploited = excluded.known_exploited, kev_added_at = excluded.kev_added_at;

-- name: ListAgentFirstSeen :many
SELECT source_name, osv_id, first_seen_at FROM agent_vulnerabilities WHERE agent_id = $1;

-- name: DeleteAgentVulnerabilities :exec
DELETE FROM agent_vulnerabilities WHERE agent_id = $1;

-- name: InsertAgentVulnerabilities :copyfrom
INSERT INTO agent_vulnerabilities (agent_id, source_name, osv_id, ecosystem, package_name,
                                   installed_version, packages, first_seen_at, fix_unreachable, kev_ignored)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10);

-- name: RecountVulnerabilities :exec
-- Rewrites the stored counts of one host, or of every host when id is NULL.
UPDATE agents a SET
    vuln_total             = c.total,
    vuln_critical          = c.critical,
    vuln_high              = c.high,
    vuln_known_exploited   = c.known_exploited,
    vuln_fixable           = c.fixable,
    vuln_exploited_fixable = c.exploited_fixable
FROM (
    SELECT g.id,
           count(f.osv_id)::integer AS total,
           (count(*) FILTER (WHERE f.severity = 'critical'))::integer AS critical,
           (count(*) FILTER (WHERE f.severity = 'high'))::integer AS high,
           (count(*) FILTER (WHERE f.known_exploited))::integer AS known_exploited,
           (count(*) FILTER (WHERE f.fixed_version IS NOT NULL))::integer AS fixable,
           (count(*) FILTER (WHERE f.known_exploited AND f.fixed_version IS NOT NULL))::integer AS exploited_fixable
    FROM agents g
    LEFT JOIN agent_findings f ON f.agent_id = g.id
    WHERE sqlc.narg('id')::uuid IS NULL OR g.id = sqlc.narg('id')::uuid
    GROUP BY g.id
) c
WHERE a.id = c.id;

-- name: ListPackageFindings :many
-- Every finding of a host, the little that grouping by source package needs.
SELECT source_name, installed_version, packages, severity, known_exploited,
       (fixed_version IS NOT NULL)::boolean AS fixable
FROM agent_findings
WHERE agent_id = $1;

-- name: CountAgentFindings :one
SELECT count(*)
FROM agent_findings
WHERE agent_id = @agent_id
  AND (sqlc.narg('source_name')::text IS NULL OR source_name = sqlc.narg('source_name')::text)
  AND (NOT @fixable_only::boolean OR fixed_version IS NOT NULL)
  AND (NOT @exploited_only::boolean OR known_exploited);

-- name: ListAgentFindings :many
SELECT osv_id, source_name, installed_version, packages, first_seen_at, cve_ids, summary, severity,
       cvss_score, fixed_version, known_exploited, kev_added_at
FROM agent_findings
WHERE agent_id = @agent_id
  AND (sqlc.narg('source_name')::text IS NULL OR source_name = sqlc.narg('source_name')::text)
  AND (NOT @fixable_only::boolean OR fixed_version IS NOT NULL)
  AND (NOT @exploited_only::boolean OR known_exploited)
ORDER BY known_exploited DESC,
    CASE severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 WHEN 'low' THEN 3 ELSE 4 END,
    cvss_score DESC NULLS LAST, osv_id, source_name
LIMIT @page_limit OFFSET @page_offset;

-- name: ListExploitedFixable :many
-- The findings that alert: known exploited and with a fix. cves are only the
-- ids that are in the catalog.
SELECT a.id AS agent_id, a.hostname, a.os_id, f.source_name, f.installed_version, f.packages,
       ARRAY(SELECT k.cve FROM kev_entries k
             WHERE k.cve = ANY(f.cve_ids) AND k.cve <> ALL(f.kev_ignored) ORDER BY k.cve)::text[] AS cves
FROM agent_findings f
JOIN agents a ON a.id = f.agent_id
WHERE f.known_exploited AND f.fixed_version IS NOT NULL
ORDER BY a.id, f.source_name, f.osv_id;

-- name: DeleteUnusedVulnRecords :execrows
DELETE FROM vulnerability_records WHERE ctid IN (
    SELECT r.ctid FROM vulnerability_records r
    WHERE r.fetched_at < @cutoff AND NOT EXISTS (
        SELECT 1 FROM agent_vulnerabilities v
        WHERE v.osv_id = r.osv_id AND v.ecosystem = r.ecosystem AND v.package_name = r.package_name)
    LIMIT @batch
);

-- name: GetKEVUpdatedAt :one
SELECT updated_at FROM kev_feed;

-- name: DeleteKEVEntries :exec
DELETE FROM kev_entries;

-- name: InsertKEVEntries :copyfrom
INSERT INTO kev_entries (cve, date_added, name, ransomware) VALUES ($1, $2, $3, $4);

-- name: RecordKEVUpdated :exec
INSERT INTO kev_feed (id, updated_at) VALUES (true, $1)
ON CONFLICT (id) DO UPDATE SET updated_at = excluded.updated_at;

-- name: ApplyKEV :execrows
-- Brings known_exploited of the cached records in step with the catalog.
UPDATE vulnerability_records r
SET known_exploited = m.exploited, kev_added_at = m.added
FROM (
    SELECT x.osv_id, x.ecosystem, x.package_name,
           count(k.cve) > 0 AS exploited, min(k.date_added)::timestamptz AS added
    FROM vulnerability_records x
    LEFT JOIN LATERAL unnest(x.cve_ids) AS c(cve) ON true
    LEFT JOIN kev_entries k ON k.cve = c.cve
    GROUP BY x.osv_id, x.ecosystem, x.package_name
) m
WHERE r.osv_id = m.osv_id AND r.ecosystem = m.ecosystem AND r.package_name = m.package_name
  AND (r.known_exploited IS DISTINCT FROM m.exploited OR r.kev_added_at IS DISTINCT FROM m.added);
