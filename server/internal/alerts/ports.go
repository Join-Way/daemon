package alerts

import (
	"context"
	"encoding/json"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/join-way/daemon/server/internal/db"
	"github.com/join-way/daemon/server/internal/ports"
)

// NewPortDelay is how long a new port has to stay open before it alerts, so
// that a short-lived listener (an installer, a debugger) stays quiet.
const NewPortDelay = 10 * time.Minute

// maxAlertPorts is how many ports an alert lists.
const maxAlertPorts = 10

// PortsKeyPrefix starts the keys of an agent's new port alerts. The rest of a
// key is the time its ports opened: ports that appear in one report share one
// alert, and a port that appears later gets its own, so it is announced too.
func PortsKeyPrefix(agentID string) string { return KindNewPorts + ":" + agentID + ":" }

type alertPort struct {
	Protocol string `json:"protocol"`
	Port     int32  `json:"port"`
	Address  string `json:"address"`
	Scope    string `json:"scope"`
}

// newPortProblems lists unexpected ports that other hosts could reach, as far
// as their address says. A host that is offline or cannot read its ports is
// not judged: its open alerts stay as they are and no new one opens.
func newPortProblems(ctx context.Context, q *db.Queries, th Thresholds, now time.Time) ([]Problem, error) {
	hosts, err := q.ListPortHosts(ctx)
	if err != nil {
		return nil, err
	}
	cutoff := now.Add(-th.OfflineAfter)
	names := map[uuid.UUID]string{} // the hosts that are judged
	held := map[string]bool{}       // key prefixes of the others
	for _, h := range hosts {
		if h.Unreadable || h.LastSeenAt == nil || h.LastSeenAt.Before(cutoff) {
			held[PortsKeyPrefix(h.ID.String())] = true
			continue
		}
		names[h.ID] = h.Hostname
	}

	var problems []Problem
	if len(held) > 0 {
		open, err := q.ListOpenAlerts(ctx)
		if err != nil {
			return nil, err
		}
		for _, a := range open {
			if a.Kind == KindNewPorts && held[a.Key[:strings.LastIndexByte(a.Key, ':')+1]] {
				problems = append(problems, holdProblem(a))
			}
		}
	}

	rows, err := q.ListUnexpectedPorts(ctx, now.Add(-NewPortDelay))
	if err != nil {
		return nil, err
	}
	// The rows are ordered by host and opening time: one problem per pair.
	for start := 0; start < len(rows); {
		first := rows[start]
		var list []alertPort
		seen := map[alertPort]bool{}
		end := start
		for ; end < len(rows) && rows[end].AgentID == first.AgentID && rows[end].OpenedAt.Equal(first.OpenedAt); end++ {
			r := rows[end]
			p := alertPort{Protocol: r.Protocol, Port: r.Port, Address: r.Address, Scope: ports.Scope(r.Address)}
			if !ports.Exposed(p.Scope) {
				continue
			}
			if p.Scope == ports.ScopeAny {
				p.Address = "" // 0.0.0.0 and :: are one line
			}
			if !seen[p] {
				seen[p] = true
				list = append(list, p)
			}
		}
		start = end
		name, judged := names[first.AgentID]
		if !judged || len(list) == 0 {
			continue
		}
		problems = append(problems, Problem{
			Key:      PortsKeyPrefix(first.AgentID.String()) + strconv.FormatInt(first.OpenedAt.UnixMicro(), 10),
			Kind:     KindNewPorts,
			Severity: SeverityWarning,
			Subject:  name,
			Details: map[string]any{
				"agent_id": first.AgentID.String(), "opened_at": iso(first.OpenedAt),
				"ports": list[:min(len(list), maxAlertPorts)], "count": len(list),
			},
		})
	}
	return problems, nil
}

// holdProblem repeats an open alert unchanged.
func holdProblem(a db.Alert) Problem {
	var details map[string]any
	_ = json.Unmarshal(a.Details, &details) // unreadable details are rewritten by the next fresh reading
	return Problem{Key: a.Key, Kind: a.Kind, Severity: a.Severity, Subject: a.Subject, Details: details}
}
