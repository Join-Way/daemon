package api

import (
	"net/http"
	"testing"
	"time"
)

// sparkNow sits in the middle of a slot of both ranges' grids.
var sparkNow = time.Date(2026, 12, 14, 12, 10, 0, 0, time.UTC)

func (e *env) rollup(table, agentID string, bucket string, samples int, load float64, mem, disk any) {
	e.t.Helper()
	at, err := time.Parse(time.RFC3339, bucket)
	if err != nil {
		e.t.Fatal(err)
	}
	// table is a constant from the tests below, never input.
	e.exec(`INSERT INTO `+table+` (agent_id, bucket, sample_count, load1_avg, load1_max, mem_used_pct_avg, disk_used_pct_avg)
		VALUES ($1, $2, $3, $4, $4, $5, $6)`, agentID, at, samples, load, mem, disk)
}

func (e *env) sparklines(query string) map[string]any {
	e.t.Helper()
	status, body, _ := e.do("GET", "/api/v1/agents/sparklines"+query, adminToken, nil)
	if status != http.StatusOK {
		e.t.Fatalf("sparklines: %d %v", status, body)
	}
	return body
}

func wantPoint(t *testing.T, p map[string]any, at string, load float64, mem, disk any) {
	t.Helper()
	if p["t"] != at || p["load1_avg"] != load || p["mem_used_pct_avg"] != mem || p["disk_used_pct_avg"] != disk {
		t.Errorf("point = %v, want %s load=%v mem=%v disk=%v", p, at, load, mem, disk)
	}
}

func TestSparklinesAverageRollupsIntoSlots(t *testing.T) {
	e := newEnvAt(t, func() time.Time { return sparkNow })
	busy, _ := e.register("a-busy")
	idle, _ := e.register("b-idle")

	// Slot 09:00-09:30: weighted by samples; one bucket has no memory reading.
	e.rollup("metrics_5m", busy, "2026-12-14T09:00:00Z", 10, 1, 40, 50)
	e.rollup("metrics_5m", busy, "2026-12-14T09:25:00Z", 30, 3, nil, 70)
	// 09:30-10:00 has nothing: a gap. 10:00 has no readable memory or disk.
	e.rollup("metrics_5m", busy, "2026-12-14T10:00:00Z", 10, 0.5, nil, nil)
	// The current slot, and one bucket older than the range.
	e.rollup("metrics_5m", busy, "2026-12-14T12:05:00Z", 2, 2, 10, 20)
	e.rollup("metrics_5m", busy, "2026-12-13T12:25:00Z", 10, 9, 9, 9)
	// Hourly rows belong to the 7d range only.
	e.rollup("metrics_1h", busy, "2026-12-14T09:00:00Z", 120, 7, 7, 7)

	body := e.sparklines("")
	if body["range"] != "24h" || body["step_seconds"] != float64(1800) ||
		body["from"] != "2026-12-13T12:30:00Z" || body["to"] != "2026-12-14T12:30:00Z" {
		t.Fatalf("%v", body)
	}
	agents := list(body["agents"])
	if len(agents) != 2 || agents[0]["agent_id"] != busy || agents[1]["agent_id"] != idle {
		t.Fatalf("every agent, in list order: %v", agents)
	}
	if p, ok := agents[1]["points"].([]any); !ok || len(p) != 0 {
		t.Errorf("an agent without rollups has an empty list, got %v", agents[1]["points"])
	}
	p := list(agents[0]["points"])
	if len(p) != 3 {
		t.Fatalf("points: %v", p)
	}
	wantPoint(t, p[0], "2026-12-14T09:00:00Z", 2.5, float64(40), float64(65))
	wantPoint(t, p[1], "2026-12-14T10:00:00Z", 0.5, nil, nil)
	wantPoint(t, p[2], "2026-12-14T12:00:00Z", 2, float64(10), float64(20))
}

func TestSparklinesOverAWeekReadHourlyRollups(t *testing.T) {
	e := newEnvAt(t, func() time.Time { return sparkNow })
	id, _ := e.register("web-1")
	body := e.sparklines("?range=7d")
	if body["step_seconds"] != float64(12600) {
		t.Fatalf("%v", body)
	}
	from, err := time.Parse(time.RFC3339, body["from"].(string))
	if err != nil {
		t.Fatal(err)
	}
	if to := from.Add(7 * 24 * time.Hour); body["to"] != to.Format(time.RFC3339) || !to.After(sparkNow) ||
		to.Sub(sparkNow) > 12600*time.Second || from.Unix()%12600 != 0 {
		t.Fatalf("48 aligned slots ending after now: %v", body)
	}

	// Two hourly rows in the first slot.
	first := from.Truncate(time.Hour).Add(time.Hour)
	e.rollup("metrics_1h", id, first.Format(time.RFC3339), 100, 1, 20, 30)
	e.rollup("metrics_1h", id, first.Add(time.Hour).Format(time.RFC3339), 100, 2, 40, 50)
	e.rollup("metrics_5m", id, first.Format(time.RFC3339), 10, 9, 9, 9)
	p := list(list(e.sparklines("?range=7d")["agents"])[0]["points"])
	if len(p) != 1 {
		t.Fatalf("points: %v", p)
	}
	wantPoint(t, p[0], from.Format(time.RFC3339), 1.5, float64(30), float64(40))
}

func TestSparklinesErrors(t *testing.T) {
	e := newEnv(t)
	_, token := e.register("web-1")
	if status, _, _ := e.do("GET", "/api/v1/agents/sparklines", "", nil); status != http.StatusUnauthorized {
		t.Errorf("no token: %d", status)
	}
	if status, _, _ := e.do("GET", "/api/v1/agents/sparklines", token, nil); status != http.StatusUnauthorized {
		t.Errorf("agent token: %d", status)
	}
	if status, _, _ := e.do("GET", "/api/v1/agents/sparklines?range=1h", adminToken, nil); status != http.StatusUnprocessableEntity {
		t.Errorf("unknown range: %d", status)
	}
}
