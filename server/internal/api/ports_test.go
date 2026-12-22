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

// ports reads GET …/ports.
func (e *env) listPorts(id string) (body map[string]any, list []map[string]any) {
	e.t.Helper()
	status, body, _ := e.do("GET", "/api/v1/agents/"+id+"/ports", adminToken, nil)
	if status != http.StatusOK {
		e.t.Fatalf("ports: %d %v", status, body)
	}
	for _, p := range body["ports"].([]any) {
		list = append(list, p.(map[string]any))
	}
	return body, list
}

func TestListAndAcceptPorts(t *testing.T) {
	e := newEnv(t)
	id, token := e.register("web-1")

	body, list := e.listPorts(id)
	if body["status"] != "not_reported" || body["reported_at"] != nil || len(list) != 0 || body["truncated"] != false {
		t.Errorf("before the first report: %v", body)
	}

	listener := func(address string, port int) map[string]any {
		return map[string]any{"protocol": "tcp", "address": address, "port": port}
	}
	e.sendPorts(token, map[string]any{"ports": []any{listener("127.0.0.1", 5432)}})
	e.sendPorts(token, map[string]any{"ports": []any{
		listener("::", 4444), listener("127.0.0.1", 5432), listener("10.0.0.2", 9000), listener("203.0.113.5", 9001),
	}})
	body, list = e.listPorts(id)
	got := ""
	for _, p := range list {
		got += fmt.Sprintf("%v:%v %v %v; ", p["address"], p["port"], p["scope"], p["is_new"])
	}
	if want := ":::4444 any true; 127.0.0.1:5432 loopback false; 10.0.0.2:9000 private true; 203.0.113.5:9001 public true; "; got != want ||
		body["status"] != "ok" || body["reported_at"] == nil || body["error"] != nil {
		t.Errorf("%q %v", got, body)
	}

	accept := func(agent string, p any) int {
		status, _, _ := e.do("POST", "/api/v1/agents/"+agent+"/ports/accept", adminToken, p)
		return status
	}
	// The address may be written another way.
	if status := accept(id, listener("0:0::0", 4444)); status != 204 {
		t.Fatalf("accept: %d", status)
	}
	if status := accept(id, listener("::", 4444)); status != 204 {
		t.Errorf("accepting twice: %d", status)
	}
	if _, list = e.listPorts(id); list[0]["is_new"] != false {
		t.Errorf("still new: %v", list[0])
	}
	if status := accept(id, listener("::", 4445)); status != 404 {
		t.Errorf("unknown port: %d", status)
	}
	const nobody = "00000000-0000-4000-8000-000000000000"
	if status := accept(nobody, listener("::", 4444)); status != 404 {
		t.Errorf("unknown agent: %d", status)
	}
	if status, _, _ := e.do("GET", "/api/v1/agents/"+nobody+"/ports", adminToken, nil); status != 404 {
		t.Errorf("unknown agent: %d", status)
	}
	if status := accept(id, listener("web-1", 1)); status != 422 {
		t.Errorf("bad address: %d", status)
	}
	if status, _, _ := e.do("POST", "/api/v1/agents/"+id+"/ports/accept", "", listener("::", 4444)); status != 401 {
		t.Errorf("no token: %d", status)
	}
	if status, _, _ := e.do("POST", "/api/v1/agents/"+id+"/ports/accept", token, listener("::", 4444)); status != 401 {
		t.Errorf("an agent token: %d", status)
	}

	// An error keeps the last list and says why.
	e.sendPorts(token, map[string]any{"ports": []any{}, "error": "cannot read /proc/net/tcp: permission denied"})
	body, list = e.listPorts(id)
	if body["status"] != "error" || body["error"] == nil || len(list) != 4 {
		t.Errorf("after an error: %v", body)
	}
}
