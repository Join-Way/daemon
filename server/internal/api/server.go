// Package api implements the daemon API v1. The interface and request and
// response types are generated from api/openapi.yaml (gen.go); this package
// only fills in the behaviour. Handlers return typed responses and never
// write to the http.ResponseWriter themselves.
package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"net/url"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/join-way/daemon/protocol"
	"github.com/join-way/daemon/server/internal/alerts"
	"github.com/join-way/daemon/server/internal/auth"
	"github.com/join-way/daemon/server/internal/config"
	"github.com/join-way/daemon/server/internal/db"
	"github.com/join-way/daemon/server/internal/inventory"
	"github.com/join-way/daemon/server/internal/ports"
)

// Server implements StrictServerInterface.
type Server struct {
	Pool   *pgxpool.Pool
	Config config.Config
	Log    *slog.Logger
	Now    func() time.Time

	enrollLimit *auth.Limiter // set by NewHandler
}

var _ StrictServerInterface = (*Server)(nil)

func (s *Server) q() *db.Queries { return db.New(s.Pool) }

func (s *Server) now() time.Time {
	if s.Now != nil {
		return s.Now().UTC()
	}
	return time.Now().UTC()
}

var bearer = "Bearer"

func unauthorizedBody(detail string) UnauthorizedJSONResponse {
	return UnauthorizedJSONResponse{
		Body:    protocol.Error{Detail: detail},
		Headers: UnauthorizedResponseHeaders{WWWAuthenticate: &bearer},
	}
}

// errNoAgent means an agent operation ran without an authenticated agent:
// the gate did not run. Fail closed.
var errNoAgent = errors.New("no authenticated agent in request context")

// --- meta -----------------------------------------------------------------------

// Healthz reports whether the server can reach its database.
func (s *Server) Healthz(ctx context.Context, _ HealthzRequestObject) (HealthzResponseObject, error) {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	if err := s.Pool.Ping(ctx); err != nil {
		return Healthz503JSONResponse{Status: protocol.HealthStatusUnavailable}, nil
	}
	return Healthz200JSONResponse{Status: protocol.HealthStatusOk}, nil
}

// --- agents ---------------------------------------------------------------------

// RegisterAgent enrolls a host and returns its token, once.
func (s *Server) RegisterAgent(ctx context.Context, req RegisterAgentRequestObject) (RegisterAgentResponseObject, error) {
	clientIP := clientIPFrom(ctx)
	result, wait := s.enrollLimit.Try(clientIP, req.Body.EnrollToken, s.Config.EnrollToken)
	switch result {
	case auth.Accepted:
	case auth.Limited:
		retryAfter := retryAfterSeconds(wait)
		return RegisterAgent429JSONResponse{TooManyAttemptsJSONResponse{
			Body:    protocol.Error{Detail: tooManyAttempts},
			Headers: TooManyAttemptsResponseHeaders{RetryAfter: &retryAfter},
		}}, nil
	default:
		if result == auth.LimitReached {
			s.Log.Warn("too many wrong enrollment tokens, limiting this address", "client_ip", clientIP)
		}
		return RegisterAgent401JSONResponse{unauthorizedBody("invalid enrollment token")}, nil
	}
	token, err := auth.NewAgentToken()
	if err != nil {
		return nil, err
	}
	h := req.Body.Host
	id, err := s.q().CreateAgent(ctx, db.CreateAgentParams{
		Hostname: h.Hostname, Os: h.Os, Kernel: h.Kernel, Arch: h.Arch, AgentVersion: h.AgentVersion,
		TokenHash: auth.HashToken(token),
	})
	if err != nil {
		return nil, err
	}
	return RegisterAgent201JSONResponse{AgentId: id.String(), AgentToken: token}, nil
}

// maxCapabilityKey is the longest capability name (OpenAPI 3.0 cannot say it).
const maxCapabilityKey = 64

// Heartbeat records host info, metrics and, when sent, the package inventory.
func (s *Server) Heartbeat(ctx context.Context, req HeartbeatRequestObject) (HeartbeatResponseObject, error) {
	agentID, ok := agentFrom(ctx)
	if !ok {
		return nil, errNoAgent
	}
	body := req.Body
	caps := protocol.Capabilities{}
	if body.Capabilities != nil {
		caps = *body.Capabilities
	}
	for k := range caps {
		if len(k) > maxCapabilityKey {
			return Heartbeat422JSONResponse{InvalidJSONResponse{
				Detail: fmt.Sprintf("body /capabilities: key longer than %d characters", maxCapabilityKey),
			}}, nil
		}
	}

	var report *ports.Report
	if body.ListeningPorts != nil {
		var detail string
		if report, detail = portsReport(*body.ListeningPorts); detail != "" {
			return Heartbeat422JSONResponse{InvalidJSONResponse{Detail: detail}}, nil
		}
	}

	now := s.now()
	m := body.Metrics
	lastMetrics, err := json.Marshal(protocol.LastMetrics{
		UptimeSeconds: m.UptimeSeconds, Load1: m.Load1, CpuCount: m.CpuCount,
		MemTotalBytes: m.MemTotalBytes, MemAvailableBytes: m.MemAvailableBytes,
		DiskTotalBytes: m.DiskTotalBytes, DiskFreeBytes: m.DiskFreeBytes, ReceivedAt: now,
	})
	if err != nil {
		return nil, err
	}
	capsJSON, err := json.Marshal(caps)
	if err != nil {
		return nil, err
	}

	err = db.InTx(ctx, s.Pool, func(q *db.Queries, _ pgx.Tx) error {
		h := body.Host
		var portsReportedAt *time.Time
		if report != nil {
			portsReportedAt = &now
		}
		if err := q.RecordHeartbeat(ctx, db.RecordHeartbeatParams{
			ID: agentID, Hostname: h.Hostname, Os: h.Os, Kernel: h.Kernel, Arch: h.Arch, AgentVersion: h.AgentVersion,
			LastSeenAt: &now, LastMetrics: lastMetrics, Capabilities: capsJSON,
			OsID: h.OsId, OsVersionID: h.OsVersionId, PortsReportedAt: portsReportedAt,
		}); err != nil {
			return err
		}
		if body.Packages != nil {
			if err := s.recordInventory(ctx, q, agentID, inventory.FromProtocol(*body.Packages), now); err != nil {
				return err
			}
		}
		if body.Updates != nil {
			if err := recordUpdates(ctx, q, agentID, *body.Updates, now); err != nil {
				return err
			}
		}
		// After RecordHeartbeat, which locks the agent row.
		if report != nil {
			if err := ports.Record(ctx, q, agentID, *report, now); err != nil {
				return err
			}
		}
		return q.InsertHeartbeat(ctx, db.InsertHeartbeatParams{
			AgentID: agentID, ReceivedAt: now, UptimeSeconds: m.UptimeSeconds, Load1: m.Load1, CpuCount: m.CpuCount,
			MemTotalBytes: m.MemTotalBytes, MemAvailableBytes: m.MemAvailableBytes,
			DiskTotalBytes: m.DiskTotalBytes, DiskFreeBytes: m.DiskFreeBytes,
		})
	})
	if err != nil {
		return nil, err
	}
	return Heartbeat204Response{}, nil
}

// recordInventory stores the new snapshot and its changes. The first
// snapshot is a baseline, not a burst of "added" events.
func (s *Server) recordInventory(ctx context.Context, q *db.Queries, agentID uuid.UUID, pkgs []inventory.Package, now time.Time) error {
	oldJSON, err := q.LockAgentPackages(ctx, agentID)
	if err != nil {
		return err
	}
	changed := true // the first snapshot
	if oldJSON != nil {
		var old []inventory.Package
		if err := json.Unmarshal(oldJSON, &old); err != nil {
			return fmt.Errorf("stored inventory of %s: %w", agentID, err)
		}
		changed = !inventory.Equal(old, pkgs)
		changes := inventory.Diff(old, pkgs)
		if len(changes) > 0 {
			rows := make([]db.InsertInventoryEventsParams, len(changes))
			for i, c := range changes {
				rows[i] = db.InsertInventoryEventsParams{
					AgentID: agentID, OccurredAt: now, Action: c.Action, Name: c.Name, Arch: c.Arch,
					OldVersion: c.OldVersion, NewVersion: c.NewVersion,
				}
			}
			if _, err := q.InsertInventoryEvents(ctx, rows); err != nil {
				return err
			}
		}
	}
	newJSON, err := json.Marshal(pkgs)
	if err != nil {
		return err
	}
	count := int32(len(pkgs)) //nolint:gosec // the spec caps packages at 50 000
	return q.SetAgentPackages(ctx, db.SetAgentPackagesParams{
		ID: agentID, Packages: newJSON, PackageCount: &count, PackagesUpdatedAt: &now, Changed: changed,
	})
}

// GetTasks returns the agent's pending tasks. The task queue arrives with a
// later module; the contract exists now so the agent's loop never changes.
func (s *Server) GetTasks(ctx context.Context, _ GetTasksRequestObject) (GetTasksResponseObject, error) {
	if _, ok := agentFrom(ctx); !ok {
		return nil, errNoAgent
	}
	return GetTasks200JSONResponse{Tasks: []protocol.Task{}}, nil
}

// ListAgents is the dashboard's server list.
func (s *Server) ListAgents(ctx context.Context, _ ListAgentsRequestObject) (ListAgentsResponseObject, error) {
	rows, err := s.q().ListAgents(ctx, nil)
	if err != nil {
		return nil, err
	}
	out := make([]protocol.AgentSummary, 0, len(rows))
	for _, a := range rows {
		out = append(out, s.summary(a))
	}
	return ListAgents200JSONResponse{Agents: out, OfflineAfterSeconds: int(s.Config.OfflineAfter.Seconds())}, nil
}

// summary builds the dashboard view of one agent row.
func (s *Server) summary(a db.ListAgentsRow) protocol.AgentSummary {
	status := protocol.Offline
	if a.LastSeenAt != nil && !a.LastSeenAt.Before(s.now().Add(-s.Config.OfflineAfter)) {
		status = protocol.Online
	}
	caps := protocol.Capabilities{}
	if a.Capabilities != nil {
		if err := json.Unmarshal(a.Capabilities, &caps); err != nil {
			s.Log.Warn("unreadable capabilities", "agent", a.ID, "error", err)
		}
	}
	var lm *protocol.LastMetrics
	if a.LastMetrics != nil {
		// Unknown keys (older server versions) are ignored, not fatal.
		var v protocol.LastMetrics
		if err := json.Unmarshal(a.LastMetrics, &v); err == nil {
			lm = &v
		} else {
			s.Log.Warn("unreadable last_metrics", "agent", a.ID, "error", err)
		}
	}
	out := protocol.AgentSummary{
		Id: a.ID.String(), Hostname: a.Hostname, Os: a.Os, Kernel: a.Kernel, Arch: a.Arch,
		AgentVersion: a.AgentVersion, Status: status, CreatedAt: a.CreatedAt.UTC(),
		LastSeenAt: utcPtr(a.LastSeenAt), LastMetrics: lm, Capabilities: caps,
		PackageCount: intPtr(a.PackageCount), PackagesUpdatedAt: utcPtr(a.PackagesUpdatedAt),
		RebootRequired: a.RebootRequired, RebootRequiredSince: utcPtr(a.RebootRequiredSince),
		PackageManager: packageManager(a.PackageManager), OldestSecurityUpdateAt: utcPtr(a.OldestSecurityAt),
		Vulnerabilities: s.vulnerabilitySummary(a),
	}
	// Counts stay null until the agent reported a list once: 0 would claim
	// "up to date" for a host that was never checked.
	if a.UpdatesListedAt != nil {
		out.UpdateCount, out.MajorUpdateCount = intPtr(&a.UpdateCount), intPtr(&a.MajorUpdateCount)
		// apk cannot tell security updates apart: unknown, not zero.
		if a.UpdateCount == 0 || a.SecurityKnownCount > 0 {
			out.SecurityUpdateCount = intPtr(&a.SecurityUpdateCount)
		}
	}
	return out
}

// packageManager narrows the reported name to the ones the contract lists;
// anything else is unknown to the dashboard.
func packageManager(name *string) *protocol.AgentSummaryPackageManager {
	if name == nil {
		return nil
	}
	m := protocol.AgentSummaryPackageManager(*name)
	if !m.Valid() {
		return nil
	}
	return &m
}

// DeleteAgent forgets an agent. Its alerts are dropped without a "back
// online" message.
func (s *Server) DeleteAgent(ctx context.Context, req DeleteAgentRequestObject) (DeleteAgentResponseObject, error) {
	id := req.AgentId
	var deleted int64
	err := db.InTx(ctx, s.Pool, func(q *db.Queries, _ pgx.Tx) error {
		if err := q.DeleteAlertsByKey(ctx, alerts.AgentKeys(id.String())); err != nil {
			return err
		}
		for _, prefix := range []string{alerts.VulnerabilityKeyPrefix(id.String()), alerts.PortsKeyPrefix(id.String())} {
			if err := q.DeleteAlertsByPrefix(ctx, prefix); err != nil {
				return err
			}
		}
		n, err := q.DeleteAgent(ctx, id)
		deleted = n
		return err
	})
	if err != nil {
		return nil, err
	}
	if deleted == 0 {
		return DeleteAgent404JSONResponse{NotFoundJSONResponse{Detail: "agent not found"}}, nil
	}
	return DeleteAgent204Response{}, nil
}

// --- site checks ------------------------------------------------------------------

// ListChecks returns every check with its 24-hour uptime.
func (s *Server) ListChecks(ctx context.Context, _ ListChecksRequestObject) (ListChecksResponseObject, error) {
	q := s.q()
	rows, err := q.ListChecks(ctx)
	if err != nil {
		return nil, err
	}
	uptimes, err := q.CheckUptimes(ctx, s.now().Add(-24*time.Hour))
	if err != nil {
		return nil, err
	}
	byID := make(map[uuid.UUID]float64, len(uptimes))
	for _, u := range uptimes {
		byID[u.CheckID] = math.Round(u.Uptime*100) / 100
	}
	out := make([]protocol.CheckOut, 0, len(rows))
	for _, c := range rows {
		o := checkOut(c)
		if u, ok := byID[c.ID]; ok {
			o.Uptime24h = &u
		}
		out = append(out, o)
	}
	return ListChecks200JSONResponse{Checks: out}, nil
}

// CreateCheck starts checking a URL. The first probe runs within seconds.
func (s *Server) CreateCheck(ctx context.Context, req CreateCheckRequestObject) (CreateCheckResponseObject, error) {
	name := strings.TrimSpace(req.Body.Name)
	if name == "" {
		return CreateCheck422JSONResponse{InvalidJSONResponse{Detail: "body /name: must not be blank"}}, nil
	}
	normalized, err := normalizeURL(req.Body.Url)
	if err != nil {
		return CreateCheck422JSONResponse{InvalidJSONResponse{Detail: "body /url: " + err.Error()}}, nil
	}
	interval := int32(60)
	if req.Body.IntervalSeconds != nil {
		interval = int32(*req.Body.IntervalSeconds) //nolint:gosec // the spec bounds it to 30..3600
	}
	c, err := s.q().CreateCheck(ctx, db.CreateCheckParams{Name: name, Url: normalized, IntervalSeconds: interval})
	if err != nil {
		return nil, err
	}
	return CreateCheck201JSONResponse(checkOut(c)), nil
}

// normalizeURL accepts absolute http(s) URLs with a host and gives a bare
// host a "/" path, so "https://shop.example.com" and "…com/" are one check.
func normalizeURL(raw string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return "", errors.New("not a valid URL")
	}
	u.Scheme = strings.ToLower(u.Scheme)
	if (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" {
		return "", errors.New("must be an absolute http or https URL")
	}
	if u.User != nil {
		return "", errors.New("must not contain credentials")
	}
	u.Host = strings.ToLower(u.Host)
	if u.Path == "" {
		u.Path = "/"
	}
	return u.String(), nil
}

// DeleteCheck stops checking a URL. Its alerts are dropped without a
// "resolved" message.
func (s *Server) DeleteCheck(ctx context.Context, req DeleteCheckRequestObject) (DeleteCheckResponseObject, error) {
	id := req.CheckId
	var deleted int64
	err := db.InTx(ctx, s.Pool, func(q *db.Queries, _ pgx.Tx) error {
		if err := q.DeleteAlertsByKey(ctx, alerts.CheckKeys(id.String())); err != nil {
			return err
		}
		n, err := q.DeleteCheck(ctx, id)
		deleted = n
		return err
	})
	if err != nil {
		return nil, err
	}
	if deleted == 0 {
		return DeleteCheck404JSONResponse{NotFoundJSONResponse{Detail: "check not found"}}, nil
	}
	return DeleteCheck204Response{}, nil
}

func checkOut(c db.Check) protocol.CheckOut {
	return protocol.CheckOut{
		Id: c.ID.String(), Name: c.Name, Url: c.Url, IntervalSeconds: int(c.IntervalSeconds),
		CreatedAt: c.CreatedAt.UTC(), Status: protocol.CheckOutStatus(c.Status),
		ConsecutiveFailures: int(c.ConsecutiveFailures),
		LastCheckedAt:       utcPtr(c.LastCheckedAt), LastHttpStatus: intPtr(c.LastHttpStatus),
		LastLatencyMs: intPtr(c.LastLatencyMs), LastError: c.LastError,
		CertExpiresAt: utcPtr(c.CertExpiresAt), CertError: c.CertError,
		Domain: c.Domain, DomainExpiresAt: utcPtr(c.DomainExpiresAt), DomainError: c.DomainError,
	}
}

// --- alerts ---------------------------------------------------------------------

// ListAlerts returns alerts, newest first; open ones only unless asked.
func (s *Server) ListAlerts(ctx context.Context, req ListAlertsRequestObject) (ListAlertsResponseObject, error) {
	openOnly := req.Params.OpenOnly == nil || *req.Params.OpenOnly
	rows, err := s.q().ListAlerts(ctx, openOnly)
	if err != nil {
		return nil, err
	}
	out := make([]protocol.AlertOut, 0, len(rows))
	for _, a := range rows {
		details := map[string]any{}
		if err := json.Unmarshal(a.Details, &details); err != nil {
			s.Log.Warn("unreadable alert details", "alert", a.ID, "error", err)
		}
		out = append(out, protocol.AlertOut{
			Id: a.ID, Kind: protocol.AlertOutKind(a.Kind), Severity: protocol.AlertOutSeverity(a.Severity),
			Subject: a.Subject, Details: details, OpenedAt: a.OpenedAt.UTC(), ResolvedAt: utcPtr(a.ResolvedAt),
		})
	}
	return ListAlerts200JSONResponse{Alerts: out, TelegramEnabled: s.Config.TelegramEnabled()}, nil
}

func utcPtr(t *time.Time) *time.Time {
	if t == nil {
		return nil
	}
	u := t.UTC()
	return &u
}

func intPtr(v *int32) *int {
	if v == nil {
		return nil
	}
	n := int(*v)
	return &n
}
