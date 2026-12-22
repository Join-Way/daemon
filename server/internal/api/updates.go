package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/join-way/daemon/protocol"
	"github.com/join-way/daemon/server/internal/db"
	"github.com/join-way/daemon/server/internal/inventory"
	"github.com/join-way/daemon/server/internal/updates"
)

// recordUpdates stores one updates report (ADR-0005). A successful report
// replaces the agent's list but keeps first_seen_at for packages that still
// have an update; a failed one keeps the previous list and records why.
func recordUpdates(ctx context.Context, q *db.Queries, agentID uuid.UUID, r protocol.UpdatesReport, now time.Time) error {
	failure := r.Error
	if failure != nil && *failure == "" {
		failure = nil
	}
	if failure == nil {
		if err := replaceUpdates(ctx, q, agentID, r.Updates, now); err != nil {
			return err
		}
	}
	reasons := []string{}
	if r.RebootReasons != nil {
		reasons = *r.RebootReasons
	}
	reasonsJSON, err := json.Marshal(reasons)
	if err != nil {
		return err
	}
	return q.RecordUpdateReport(ctx, db.RecordUpdateReportParams{
		ID: agentID, Manager: &r.Manager, CheckedAt: &now, Error: failure,
		MetadataAt: utcPtr(r.MetadataRefreshedAt), RebootRequired: r.RebootRequired, RebootReasons: reasonsJSON,
	})
}

type updateKey struct{ name, arch string }

func replaceUpdates(ctx context.Context, q *db.Queries, agentID uuid.UUID, list []protocol.PackageUpdate, now time.Time) error {
	seen, err := q.ListUpdateFirstSeen(ctx, agentID)
	if err != nil {
		return err
	}
	firstSeen := make(map[updateKey]time.Time, len(seen))
	for _, s := range seen {
		firstSeen[updateKey{s.Name, s.Arch}] = s.FirstSeenAt
	}
	if err := q.DeleteAgentUpdates(ctx, agentID); err != nil {
		return err
	}

	// One row per (name, arch): a duplicate in the report must not fail the
	// whole heartbeat on the primary key. The last one wins.
	index := map[updateKey]int{}
	var rows []db.InsertPackageUpdatesParams
	for _, u := range list {
		arch, origin, current := deref(u.Arch), deref(u.Origin), deref(u.CurrentVersion)
		k := updateKey{u.Name, arch}
		since, ok := firstSeen[k]
		if !ok {
			since = now
		}
		row := db.InsertPackageUpdatesParams{
			AgentID: agentID, Name: u.Name, Arch: arch, CurrentVersion: u.CurrentVersion,
			CandidateVersion: u.CandidateVersion, Origin: origin, Security: u.Security,
			Major: updates.IsMajor(current, u.CandidateVersion), FirstSeenAt: since,
		}
		if i, dup := index[k]; dup {
			rows[i] = row
			continue
		}
		index[k] = len(rows)
		rows = append(rows, row)
	}
	if len(rows) == 0 {
		return nil
	}
	_, err = q.InsertPackageUpdates(ctx, rows)
	return err
}

func deref(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

// GetAgent returns one agent with its pending updates and reboot status.
func (s *Server) GetAgent(ctx context.Context, req GetAgentRequestObject) (GetAgentResponseObject, error) {
	q := s.q()
	rows, err := q.ListAgents(ctx, &req.AgentId)
	if err != nil {
		return nil, err
	}
	if len(rows) == 0 {
		return GetAgent404JSONResponse{NotFoundJSONResponse{Detail: "agent not found"}}, nil
	}
	st, err := q.GetAgentUpdateStatus(ctx, req.AgentId)
	if err != nil {
		return nil, err
	}
	list, err := q.ListPackageUpdates(ctx, req.AgentId)
	if err != nil {
		return nil, err
	}

	status := protocol.UpdateStatus{
		Manager: st.PackageManager, CheckedAt: utcPtr(st.UpdatesCheckedAt), ListedAt: utcPtr(st.UpdatesListedAt),
		Error: st.UpdatesError, MetadataRefreshedAt: utcPtr(st.PackageMetadataAt),
		RebootRequired: st.RebootRequired, RebootRequiredSince: utcPtr(st.RebootRequiredSince),
		RebootReasons: []string{}, Updates: make([]protocol.PackageUpdateOut, 0, len(list)),
	}
	if st.RebootReasons != nil {
		if err := json.Unmarshal(st.RebootReasons, &status.RebootReasons); err != nil {
			s.Log.Warn("unreadable reboot_reasons", "agent", req.AgentId, "error", err)
			status.RebootReasons = []string{}
		}
	}
	for _, u := range list {
		status.Updates = append(status.Updates, protocol.PackageUpdateOut{
			Name: u.Name, Arch: u.Arch, CurrentVersion: u.CurrentVersion, CandidateVersion: u.CandidateVersion,
			Origin: u.Origin, Security: u.Security, Major: u.Major, FirstSeenAt: u.FirstSeenAt.UTC(),
		})
	}
	return GetAgent200JSONResponse{Agent: s.summary(rows[0]), Updates: status}, nil
}

// ListAgentPackages returns the latest inventory snapshot of one agent.
func (s *Server) ListAgentPackages(ctx context.Context, req ListAgentPackagesRequestObject) (ListAgentPackagesResponseObject, error) {
	row, err := s.q().GetAgentPackages(ctx, req.AgentId)
	if errors.Is(err, pgx.ErrNoRows) {
		return ListAgentPackages404JSONResponse{NotFoundJSONResponse{Detail: "agent not found"}}, nil
	}
	if err != nil {
		return nil, err
	}
	var stored []inventory.Package
	if row.Packages != nil {
		if err := json.Unmarshal(row.Packages, &stored); err != nil {
			return nil, fmt.Errorf("stored inventory of %s: %w", req.AgentId, err)
		}
	}
	out := make([]protocol.Package, len(stored))
	for i, p := range stored {
		arch := p.Arch
		out[i] = protocol.Package{Name: p.Name, Version: p.Version, Arch: &arch}
		if p.SourceName != "" {
			out[i].SourceName = &p.SourceName
		}
		if p.SourceVersion != "" {
			out[i].SourceVersion = &p.SourceVersion
		}
	}
	return ListAgentPackages200JSONResponse{Packages: out, UpdatedAt: utcPtr(row.PackagesUpdatedAt)}, nil
}

// defaultEventLimit is how many inventory events a page has unless asked.
const defaultEventLimit = 200

// ListInventoryEvents returns one agent's package changes, newest first.
func (s *Server) ListInventoryEvents(ctx context.Context, req ListInventoryEventsRequestObject) (ListInventoryEventsResponseObject, error) {
	q := s.q()
	exists, err := q.AgentExists(ctx, req.AgentId)
	if err != nil {
		return nil, err
	}
	if !exists {
		return ListInventoryEvents404JSONResponse{NotFoundJSONResponse{Detail: "agent not found"}}, nil
	}
	limit := int32(defaultEventLimit)
	if req.Params.Limit != nil {
		limit = int32(*req.Params.Limit) //nolint:gosec // the spec bounds it to 1..1000
	}
	rows, err := q.ListInventoryEvents(ctx, db.ListInventoryEventsParams{AgentID: req.AgentId, Limit: limit})
	if err != nil {
		return nil, err
	}
	out := make([]protocol.InventoryEvent, len(rows))
	for i, r := range rows {
		out[i] = protocol.InventoryEvent{
			OccurredAt: r.OccurredAt.UTC(), Action: protocol.InventoryEventAction(r.Action), Name: r.Name, Arch: r.Arch,
			OldVersion: r.OldVersion, NewVersion: r.NewVersion,
		}
	}
	return ListInventoryEvents200JSONResponse{Events: out}, nil
}
