package api

// Listening ports (ADR-0007).

import (
	"fmt"
	"net/http"
	"testing"

	"github.com/join-way/daemon/server/internal/ports"
)

// tcpPorts builds a report of TCP ports on every address.
func tcpPorts(numbers ...int) map[string]any {
	list := make([]any, len(numbers))
	for i, n := range numbers {
		list[i] = map[string]any{"protocol": "tcp", "address": "0.0.0.0", "port": n}
	}
	return map[string]any{"ports": list}
}

func (e *env) sendPorts(token string, report map[string]any) {
	e.t.Helper()
	if status := e.heartbeat(token, map[string]any{"listening_ports": report}); status != http.StatusNoContent {
		e.t.Fatalf("heartbeat: %d", status)
	}
}

// portRows describes the stored rows: "22 open accepted".
func (e *env) portRows(agentID string) []string {
	e.t.Helper()
	var out []string
	err := e.pool.QueryRow(e.t.Context(), `
		SELECT coalesce(array_agg(port || CASE WHEN closed_at IS NULL THEN ' open' ELSE ' closed' END ||
		       CASE WHEN accepted_at IS NULL THEN '' ELSE ' accepted' END ORDER BY port, address), '{}')
		FROM listening_ports WHERE agent_id = $1`, agentID).Scan(&out)
	if err != nil {
		e.t.Fatal(err)
	}
	return out
}

func (e *env) wantPortRows(agentID string, want ...string) {
	e.t.Helper()
	if got := e.portRows(agentID); fmt.Sprint(got) != fmt.Sprint(want) {
		e.t.Errorf("rows %q, want %q", got, want)
	}
}

func TestFirstPortsReportIsTheBaseline(t *testing.T) {
	e := newEnv(t)
	id, token := e.register("web-1")
	e.sendPorts(token, tcpPorts(22, 80))
	e.wantPortRows(id, "22 open accepted", "80 open accepted")

	// Anything later is new; a closed port is kept.
	e.sendPorts(token, tcpPorts(22, 4444))
	e.wantPortRows(id, "22 open accepted", "80 closed accepted", "4444 open")
	// A restarted service is still expected.
	e.sendPorts(token, tcpPorts(22, 80, 4444))
	e.wantPortRows(id, "22 open accepted", "80 open accepted", "4444 open")
}

func TestUnchangedPortsReportWritesNothing(t *testing.T) {
	e := newEnv(t)
	id, token := e.register("web-1")
	e.sendPorts(token, tcpPorts(22, 80))
	const versions = `SELECT (SELECT string_agg(xmin::text, ',' ORDER BY port) FROM listening_ports WHERE agent_id = $1) || ' ' ||
		(SELECT ports_listed_at::text || encode(ports_hash, 'hex') FROM agents WHERE id = $1)`
	read := func() (v string) {
		if err := e.pool.QueryRow(t.Context(), versions, id).Scan(&v); err != nil {
			t.Fatal(err)
		}
		return v
	}
	before := read()
	e.sendPorts(token, tcpPorts(80, 22, 22)) // order and duplicates do not matter
	if after := read(); after != before {
		t.Errorf("written: %s -> %s", before, after)
	}
}

func TestPortsErrorKeepsTheList(t *testing.T) {
	e := newEnv(t)
	id, token := e.register("web-1")

	// A host whose first report failed has no baseline yet.
	e.sendPorts(token, map[string]any{"ports": []any{}, "error": "cannot read /proc/net/tcp: permission denied"})
	e.sendPorts(token, tcpPorts(22))
	e.wantPortRows(id, "22 open accepted")

	e.sendPorts(token, map[string]any{"ports": []any{}, "error": "cannot read /proc/net/tcp: permission denied"})
	e.wantPortRows(id, "22 open accepted")
	if n := e.count("SELECT count(*) FROM agents WHERE ports_error IS NOT NULL"); n != 1 {
		t.Error("error not stored")
	}
	// The same list again clears the error.
	e.sendPorts(token, tcpPorts(22))
	if n := e.count("SELECT count(*) FROM agents WHERE ports_error IS NOT NULL"); n != 0 {
		t.Error("error not cleared")
	}
}

func TestTruncatedPortsReportClosesNothing(t *testing.T) {
	e := newEnv(t)
	id, token := e.register("web-1")
	e.sendPorts(token, tcpPorts(22, 80))
	report := tcpPorts(22)
	report["truncated"] = true
	e.sendPorts(token, report)
	e.wantPortRows(id, "22 open accepted", "80 open accepted")
}

func TestHeartbeatWithoutPortsLeavesThemAlone(t *testing.T) {
	e := newEnv(t)
	id, token := e.register("web-1")
	e.sendPorts(token, tcpPorts(22))
	if status := e.heartbeat(token, nil); status != 204 {
		t.Fatalf("heartbeat: %d", status)
	}
	e.wantPortRows(id, "22 open accepted")

	old, oldToken := e.register("old-1")
	if status := e.heartbeat(oldToken, nil); status != 204 {
		t.Fatalf("heartbeat: %d", status)
	}
	e.wantPortRows(old)
	if n := e.count("SELECT count(*) FROM agents WHERE id = $1 AND ports_reported_at IS NULL", old); n != 1 {
		t.Error("an agent that sends no ports has a report time")
	}
}

func TestInvalidPortsAreRefused(t *testing.T) {
	e := newEnv(t)
	_, token := e.register("web-1")
	for _, p := range []map[string]any{
		{"protocol": "tcp", "address": "example.com", "port": 1},
		{"protocol": "sctp", "address": "0.0.0.0", "port": 1},
		{"protocol": "tcp", "address": "0.0.0.0", "port": 0},
		{"protocol": "tcp", "address": "0.0.0.0", "port": 65536},
	} {
		body := map[string]any{"listening_ports": map[string]any{"ports": []any{p}}}
		if status := e.heartbeat(token, body); status != 422 {
			t.Errorf("%v: %d", p, status)
		}
	}
}

func TestChangingPortsCannotFillTheTable(t *testing.T) {
	e := newEnv(t)
	id, token := e.register("web-1")
	e.sendPorts(token, tcpPorts(22))
	batch := func(start int) map[string]any {
		numbers := make([]int, 1999)
		for i := range numbers {
			numbers[i] = start + i
		}
		return tcpPorts(append(numbers, 22)...)
	}
	for _, start := range []int{1000, 4000, 7000, 10000} {
		e.sendPorts(token, batch(start))
		if n := e.count("SELECT count(*) FROM listening_ports WHERE agent_id = $1", id); n > ports.MaxRows {
			t.Fatalf("%d rows", n)
		}
	}
	if n := e.count("SELECT count(*) FROM listening_ports WHERE port = 22 AND closed_at IS NULL AND accepted_at IS NOT NULL"); n != 1 {
		t.Error("the accepted port was forgotten")
	}
	if n := e.count("SELECT count(*) FROM listening_ports WHERE agent_id = $1 AND closed_at IS NULL", id); n != 2000 {
		t.Errorf("%d open ports", n)
	}
}

func TestDeletingAnAgentDeletesItsPorts(t *testing.T) {
	e := newEnv(t)
	id, token := e.register("web-1")
	e.sendPorts(token, tcpPorts(22))
	if status, _, _ := e.do("DELETE", "/api/v1/agents/"+id, adminToken, nil); status != 204 {
		t.Fatalf("delete: %d", status)
	}
	if n := e.count("SELECT count(*) FROM listening_ports"); n != 0 {
		t.Errorf("%d rows left", n)
	}
}
