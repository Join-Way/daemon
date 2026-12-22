package api

// Listening ports (ADR-0007). The ports package stores them.

import (
	"context"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"

	"github.com/join-way/daemon/protocol"
	"github.com/join-way/daemon/server/internal/db"
	"github.com/join-way/daemon/server/internal/ports"
)

// portsReport converts a report, or says why it is invalid. The contract has
// no way to require an IP address, so that is checked here.
func portsReport(r protocol.ListeningPortsReport) (*ports.Report, string) {
	out := &ports.Report{
		Ports:     make([]ports.Key, len(r.Ports)),
		Truncated: r.Truncated != nil && *r.Truncated,
		Error:     deref(r.Error),
	}
	for i, p := range r.Ports {
		address, err := ports.CanonicalAddress(p.Address)
		if err != nil {
			return nil, fmt.Sprintf("body /listening_ports/ports/%d/address: %v", i, err)
		}
		out.Ports[i] = ports.Key{Protocol: string(p.Protocol), Address: address, Port: int32(p.Port)} //nolint:gosec // the spec bounds it to 1..65535
	}
	return out, ""
}

// ListAgentPorts returns what one host listens on.
func (s *Server) ListAgentPorts(ctx context.Context, req ListAgentPortsRequestObject) (ListAgentPortsResponseObject, error) {
	q := s.q()
	state, err := q.GetPortsState(ctx, req.AgentId)
	if errors.Is(err, pgx.ErrNoRows) {
		return ListAgentPorts404JSONResponse{NotFoundJSONResponse{Detail: "agent not found"}}, nil
	}
	if err != nil {
		return nil, err
	}
	out := ListAgentPorts200JSONResponse{
		Status: protocol.PortsStatusOk, ReportedAt: utcPtr(state.PortsReportedAt),
		Error: state.PortsError, Truncated: state.PortsTruncated, Ports: []protocol.ListeningPortOut{},
	}
	switch {
	case state.PortsReportedAt == nil:
		out.Status = protocol.PortsStatusNotReported
	case state.PortsError != nil:
		out.Status = protocol.PortsStatusError
	}
	rows, err := q.ListOpenPorts(ctx, req.AgentId)
	if err != nil {
		return nil, err
	}
	for _, r := range rows {
		out.Ports = append(out.Ports, protocol.ListeningPortOut{
			Protocol: protocol.PortProtocol(r.Protocol), Address: r.Address, Port: int(r.Port),
			Scope: protocol.PortScope(ports.Scope(r.Address)), FirstSeenAt: r.FirstSeenAt.UTC(),
			IsNew: r.AcceptedAt == nil,
		})
	}
	return out, nil
}

// AcceptAgentPort marks a port as expected.
func (s *Server) AcceptAgentPort(ctx context.Context, req AcceptAgentPortRequestObject) (AcceptAgentPortResponseObject, error) {
	address, err := ports.CanonicalAddress(req.Body.Address)
	if err != nil {
		return AcceptAgentPort422JSONResponse{InvalidJSONResponse{Detail: "body /address: " + err.Error()}}, nil
	}
	now := s.now()
	n, err := s.q().AcceptPort(ctx, db.AcceptPortParams{
		AgentID: req.AgentId, Protocol: string(req.Body.Protocol), Address: address,
		Port: int32(req.Body.Port), AcceptedAt: &now, //nolint:gosec // the spec bounds it to 1..65535
	})
	if err != nil {
		return nil, err
	}
	if n == 0 {
		return AcceptAgentPort404JSONResponse{NotFoundJSONResponse{Detail: "agent or port not found"}}, nil
	}
	return AcceptAgentPort204Response{}, nil
}
