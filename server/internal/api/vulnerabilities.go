package api

import (
	"context"

	"github.com/join-way/daemon/protocol"
)

// Matching against vulnerability data (ADR-0006) is not implemented yet, so
// every host reports "pending": not scanned, which is not the same as clean.

// vulnerabilitySummary is the dashboard list's view of one agent's findings.
func vulnerabilitySummary() protocol.VulnerabilitySummary {
	return protocol.VulnerabilitySummary{Status: protocol.VulnerabilityStatusPending}
}

// ListAgentVulnerabilities returns the findings for one agent.
func (s *Server) ListAgentVulnerabilities(ctx context.Context, req ListAgentVulnerabilitiesRequestObject) (ListAgentVulnerabilitiesResponseObject, error) {
	rows, err := s.q().ListAgents(ctx, &req.AgentId)
	if err != nil {
		return nil, err
	}
	if len(rows) == 0 {
		return ListAgentVulnerabilities404JSONResponse{NotFoundJSONResponse{Detail: "agent not found"}}, nil
	}
	return ListAgentVulnerabilities200JSONResponse{
		Status:          protocol.VulnerabilityStatusPending,
		Vulnerabilities: []protocol.Vulnerability{},
	}, nil
}
