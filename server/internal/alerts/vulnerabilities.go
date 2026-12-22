package alerts

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"slices"

	"github.com/join-way/daemon/server/internal/db"
	"github.com/join-way/daemon/server/internal/vulns"
)

// maxAlertCVEs is how many CVE ids an alert names.
const maxAlertCVEs = 5

// VulnerabilityKeyPrefix starts the keys of an agent's vulnerability alerts,
// one per source package.
func VulnerabilityKeyPrefix(agentID string) string { return KindExploited + ":" + agentID + ":" }

// vulnerabilityKey hashes the source package name: it can be longer than the
// key column, and two long names must not share a cut-off key.
func vulnerabilityKey(agentID, source string) string {
	sum := sha256.Sum256([]byte(source))
	return VulnerabilityKeyPrefix(agentID) + hex.EncodeToString(sum[:16])
}

// exploitedProblems lists the source packages with a finding that is known to
// be exploited and has a fix: one per host and package.
func exploitedProblems(ctx context.Context, q *db.Queries) ([]Problem, error) {
	rows, err := q.ListExploitedFixable(ctx)
	if err != nil {
		return nil, err
	}
	var problems []Problem
	// The rows are ordered by host and source package.
	for start := 0; start < len(rows); {
		first := rows[start]
		var binaries, cves []string
		end := start
		for ; end < len(rows) && rows[end].AgentID == first.AgentID && rows[end].SourceName == first.SourceName; end++ {
			binaries = append(binaries, rows[end].Packages...)
			cves = append(cves, rows[end].Cves...)
		}
		start = end
		slices.Sort(binaries)
		binaries = slices.Compact(binaries)
		slices.Sort(cves)
		cves = slices.Compact(cves)

		osID := ""
		if first.OsID != nil {
			osID = *first.OsID
		}
		problems = append(problems, Problem{
			Key:      vulnerabilityKey(first.AgentID.String(), first.SourceName),
			Kind:     KindExploited,
			Severity: SeverityCritical,
			Subject:  first.Hostname,
			Details: map[string]any{
				"package":           first.SourceName,
				"installed_version": first.InstalledVersion,
				"cves":              cves[:min(len(cves), maxAlertCVEs)],
				"cve_count":         len(cves),
				"command":           vulns.FixCommand(osID, binaries),
				"reboot":            vulns.NeedsReboot(osID, binaries),
			},
		})
	}
	return problems, nil
}
