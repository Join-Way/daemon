package api

import (
	"cmp"
	"context"
	"errors"
	"net/url"
	"slices"

	"github.com/jackc/pgx/v5"

	"github.com/join-way/daemon/protocol"
	"github.com/join-way/daemon/server/internal/db"
	"github.com/join-way/daemon/server/internal/vulns"
)

// Findings of the matching against vulnerability data (ADR-0006). The vulnscan
// package writes them; the handlers only read.

const (
	osvPage             = "https://osv.dev/vulnerability/"
	defaultFindingLimit = 100
)

// vulnerabilityStatus says what is known about a host. Only "ok" with no
// findings means that none were found.
func (s *Server) vulnerabilityStatus(a db.ListAgentsRow) protocol.VulnerabilityStatus {
	if !s.Config.VulnScan {
		return protocol.VulnerabilityStatusDisabled
	}
	osID, version := deref(a.OsID), deref(a.OsVersionID)
	if osID == "" { // an agent too old to say what it runs on
		return protocol.VulnerabilityStatusPending
	}
	ecosystem, ok := vulns.Ecosystem(osID, version)
	if !ok || (a.VulnUncovered != nil && *a.VulnUncovered == ecosystem) {
		return protocol.VulnerabilityStatusUnsupported
	}
	if a.VulnError != nil {
		return protocol.VulnerabilityStatusError
	}
	if a.VulnScannedAt == nil {
		return protocol.VulnerabilityStatusPending
	}
	return protocol.VulnerabilityStatusOk
}

// counted tells whether a host's stored findings may be shown.
func counted(status protocol.VulnerabilityStatus) bool {
	return status == protocol.VulnerabilityStatusOk || status == protocol.VulnerabilityStatusError
}

// vulnerabilitySummary is the dashboard's view of one agent's findings.
func (s *Server) vulnerabilitySummary(a db.ListAgentsRow) protocol.VulnerabilitySummary {
	out := protocol.VulnerabilitySummary{Status: s.vulnerabilityStatus(a), KevLoaded: a.KevLoaded}
	if counted(out.Status) {
		out.ScannedAt = utcPtr(a.VulnScannedAt)
		out.Total, out.Critical, out.High = int(a.VulnTotal), int(a.VulnCritical), int(a.VulnHigh)
		out.KnownExploited, out.Fixable = int(a.VulnKnownExploited), int(a.VulnFixable)
		out.ExploitedFixable = int(a.VulnExploitedFixable)
	}
	return out
}

// ListAgentVulnerabilities returns one agent's vulnerable source packages.
func (s *Server) ListAgentVulnerabilities(ctx context.Context, req ListAgentVulnerabilitiesRequestObject) (ListAgentVulnerabilitiesResponseObject, error) {
	q := s.q()
	rows, err := q.ListAgents(ctx, &req.AgentId)
	if err != nil {
		return nil, err
	}
	if len(rows) == 0 {
		return ListAgentVulnerabilities404JSONResponse{NotFoundJSONResponse{Detail: "agent not found"}}, nil
	}
	a := rows[0]
	summary := s.vulnerabilitySummary(a)
	out := ListAgentVulnerabilities200JSONResponse{
		Status: summary.Status, ScannedAt: summary.ScannedAt, Summary: summary,
		Packages: []protocol.VulnerablePackage{},
	}
	if summary.Status == protocol.VulnerabilityStatusError {
		out.Error = a.VulnError
	}
	switch updated, err := q.GetKEVUpdatedAt(ctx); {
	case errors.Is(err, pgx.ErrNoRows):
	case err != nil:
		return nil, err
	default:
		out.KevUpdatedAt = utcPtr(&updated)
	}
	if counted(summary.Status) {
		out.KernelChecked = a.VulnKernelChecked
		findings, err := q.ListPackageFindings(ctx, req.AgentId)
		if err != nil {
			return nil, err
		}
		out.Packages = groupBySource(deref(a.OsID), findings)
	}
	return out, nil
}

// groupBySource sums the findings of each source package and orders the
// packages by what to deal with first.
func groupBySource(osID string, findings []db.ListPackageFindingsRow) []protocol.VulnerablePackage {
	type group struct {
		out       protocol.VulnerablePackage
		fixable   []string // binaries of the fixable findings
		exploited int      // exploited findings with a fix
	}
	bySource := map[string]*group{}
	for _, f := range findings {
		g := bySource[f.SourceName]
		if g == nil {
			g = &group{out: protocol.VulnerablePackage{SourceName: f.SourceName, InstalledVersion: f.InstalledVersion}}
			bySource[f.SourceName] = g
		}
		g.out.InstalledVersion = min(g.out.InstalledVersion, f.InstalledVersion)
		g.out.Packages = append(g.out.Packages, f.Packages...)
		g.out.Total++
		switch vulns.Severity(f.Severity) {
		case vulns.SeverityCritical:
			g.out.Critical++
		case vulns.SeverityHigh:
			g.out.High++
		}
		if f.KnownExploited {
			g.out.KnownExploited++
		}
		if f.Fixable {
			g.out.Fixable++
			g.fixable = append(g.fixable, f.Packages...)
			if f.KnownExploited {
				g.exploited++
			}
		}
	}

	groups := make([]*group, 0, len(bySource))
	for _, g := range bySource {
		groups = append(groups, g)
	}
	slices.SortFunc(groups, func(x, y *group) int {
		return cmp.Or(
			cmp.Compare(y.exploited, x.exploited),
			cmp.Compare(y.out.KnownExploited, x.out.KnownExploited),
			cmp.Compare(y.out.Critical, x.out.Critical),
			cmp.Compare(y.out.High, x.out.High),
			cmp.Compare(y.out.Total, x.out.Total),
			cmp.Compare(x.out.SourceName, y.out.SourceName),
		)
	})
	out := make([]protocol.VulnerablePackage, len(groups))
	for i, g := range groups {
		p := g.out
		slices.Sort(p.Packages)
		p.Packages = slices.Compact(p.Packages)
		if len(g.fixable) > 0 {
			slices.Sort(g.fixable)
			fixable := slices.Compact(g.fixable)
			if command := vulns.FixCommand(osID, fixable); command != "" {
				p.FixCommand = &command
			}
			p.NeedsReboot = vulns.NeedsReboot(osID, fixable)
		}
		out[i] = p
	}
	return out
}

// ListAgentVulnerabilityFindings returns a page of one agent's findings.
func (s *Server) ListAgentVulnerabilityFindings(ctx context.Context, req ListAgentVulnerabilityFindingsRequestObject) (ListAgentVulnerabilityFindingsResponseObject, error) {
	q := s.q()
	rows, err := q.ListAgents(ctx, &req.AgentId)
	if err != nil {
		return nil, err
	}
	if len(rows) == 0 {
		return ListAgentVulnerabilityFindings404JSONResponse{NotFoundJSONResponse{Detail: "agent not found"}}, nil
	}
	out := ListAgentVulnerabilityFindings200JSONResponse{Vulnerabilities: []protocol.Vulnerability{}}
	if !counted(s.vulnerabilityStatus(rows[0])) {
		return out, nil
	}

	params := db.ListAgentFindingsParams{
		AgentID: req.AgentId, SourceName: req.Params.SourceName, PageLimit: defaultFindingLimit,
	}
	if f := req.Params.Filter; f != nil {
		params.FixableOnly = *f == protocol.FindingFilterFixable
		params.ExploitedOnly = *f == protocol.FindingFilterExploited
	}
	if req.Params.Limit != nil {
		params.PageLimit = int32(*req.Params.Limit) //nolint:gosec // the spec bounds it to 1..500
	}
	if req.Params.Offset != nil {
		params.PageOffset = int32(*req.Params.Offset) //nolint:gosec // the spec bounds it to 0..1000000
	}
	total, err := q.CountAgentFindings(ctx, db.CountAgentFindingsParams{
		AgentID: params.AgentID, SourceName: params.SourceName,
		FixableOnly: params.FixableOnly, ExploitedOnly: params.ExploitedOnly,
	})
	if err != nil {
		return nil, err
	}
	out.Total = int(total)
	list, err := q.ListAgentFindings(ctx, params)
	if err != nil {
		return nil, err
	}
	for _, f := range list {
		out.Vulnerabilities = append(out.Vulnerabilities, protocol.Vulnerability{
			Id: f.OsvID, CveIds: f.CveIds, Summary: f.Summary,
			Severity: protocol.VulnerabilitySeverity(f.Severity), CvssScore: f.CvssScore,
			SourceName: f.SourceName, InstalledVersion: f.InstalledVersion, FixedVersion: f.FixedVersion,
			Packages: f.Packages, KnownExploited: f.KnownExploited, KevAddedAt: utcPtr(f.KevAddedAt),
			Url: osvPage + url.PathEscape(f.OsvID), FirstSeenAt: f.FirstSeenAt.UTC(),
		})
	}
	return out, nil
}
