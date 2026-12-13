package api

import (
	"net/http"
	"testing"
	"time"

	"github.com/join-way/daemon/protocol"
)

func (e *env) rawBeat(agentID string, at time.Time, load float64, memTotal, memAvail, diskTotal, diskFree int64) {
	e.t.Helper()
	e.exec(`INSERT INTO heartbeats (agent_id, received_at, uptime_seconds, load1, cpu_count, mem_total_bytes,
		mem_available_bytes, disk_total_bytes, disk_free_bytes) VALUES ($1, $2, 1, $3, 2, $4, $5, $6, $7)`,
		agentID, at, load, memTotal, memAvail, diskTotal, diskFree)
}

func (e *env) series(agentID, rng string) map[string]any {
	e.t.Helper()
	path := "/api/v1/agents/" + agentID + "/metrics"
	if rng != "" {
		path += "?range=" + rng
	}
	status, body, _ := e.do("GET", path, adminToken, nil)
	if status != http.StatusOK {
		e.t.Fatalf("metrics: %d %v", status, body)
	}
	return body
}

func points(body map[string]any) []map[string]any {
	var out []map[string]any
	for _, p := range body["points"].([]any) {
		out = append(out, p.(map[string]any))
	}
	return out
}

func TestMetricsRawPointsForShortRanges(t *testing.T) {
	e := newEnv(t)
	id, _ := e.register("web-1")
	now := time.Now().UTC()
	e.rawBeat(id, now.Add(-2*time.Hour), 9, 1000, 0, 100, 0) // outside 1h
	e.rawBeat(id, now.Add(-90*time.Second), 1, 1000, 250, 100, 40)
	e.rawBeat(id, now.Add(-60*time.Second), 2, 0, 0, 0, 0) // sources unreadable
	e.rawBeat(id, now.Add(-30*time.Second), 3, 1000, 500, 100, 50)

	body := e.series(id, "1h")
	if body["source"] != "raw" || body["range"] != "1h" || body["step_seconds"] != float64(30) {
		t.Fatalf("%v", body)
	}
	p := points(body)
	if len(p) != 3 {
		t.Fatalf("got %d points: %v", len(p), p)
	}
	if p[0]["load1_avg"] != float64(1) || p[0]["samples"] != float64(1) || p[0]["mem_used_pct_avg"] != float64(75) ||
		p[0]["disk_used_pct_max"] != float64(60) || p[0]["disk_free_min_bytes"] != float64(40) {
		t.Errorf("first point: %v", p[0])
	}
	for _, key := range []string{"mem_used_pct_avg", "disk_used_pct_avg", "disk_free_min_bytes"} {
		if v, present := p[1][key]; !present || v != nil {
			t.Errorf("unreadable source: %s = %v, want null", key, v)
		}
	}

	// The default range is 24h, also raw, and includes the older point.
	if body := e.series(id, ""); body["range"] != "24h" || body["source"] != "raw" || len(points(body)) != 4 {
		t.Fatalf("default range: %v", body)
	}
}

func TestMetricsPickTheTierByRange(t *testing.T) {
	e := newEnv(t)
	id, _ := e.register("web-1")
	bucket := time.Now().UTC().Add(-48 * time.Hour).Truncate(time.Hour)
	e.exec(`INSERT INTO metrics_5m (agent_id, bucket, sample_count, load1_avg, load1_max) VALUES ($1, $2, 10, 0.5, 1.5)`, id, bucket)
	e.exec(`INSERT INTO metrics_1h (agent_id, bucket, sample_count, load1_avg, load1_max, mem_used_pct_avg)
		VALUES ($1, $2, 120, 0.7, 2.5, 33.5)`, id, bucket)

	for _, c := range []struct {
		rng, source string
		step        float64
		load        float64
	}{
		{"7d", "5m", 300, 0.5},
		{"30d", "5m", 300, 0.5},
		{"90d", "1h", 3600, 0.7},
		{"1y", "1h", 3600, 0.7},
	} {
		body := e.series(id, c.rng)
		p := points(body)
		if body["source"] != c.source || body["step_seconds"] != c.step || len(p) != 1 || p[0]["load1_avg"] != c.load {
			t.Errorf("%s: %v", c.rng, body)
		}
	}
	if body := e.series(id, "24h"); len(points(body)) != 0 {
		t.Errorf("24h must read raw heartbeats only: %v", body)
	}
}

func TestChartSourceBoundaries(t *testing.T) {
	for _, c := range []struct {
		length time.Duration
		want   protocol.MetricSeriesSource
	}{
		{24 * time.Hour, protocol.MetricSeriesSourceRaw},
		{24*time.Hour + time.Second, protocol.MetricSeriesSourceN5m},
		{30 * 24 * time.Hour, protocol.MetricSeriesSourceN5m},
		{30*24*time.Hour + time.Second, protocol.MetricSeriesSourceN1h},
	} {
		if got := ChartSource(c.length); got != c.want {
			t.Errorf("%s: %s, want %s", c.length, got, c.want)
		}
	}
}

func TestMetricsStepIgnoresOutages(t *testing.T) {
	e := newEnv(t)
	id, _ := e.register("web-1")
	now := time.Now().UTC()
	// Every 60 s, with a 40-minute outage in the middle.
	for _, ago := range []time.Duration{50, 49, 48, 47, 7, 6, 5} {
		e.rawBeat(id, now.Add(-ago*time.Minute), 1, 1, 1, 1, 1)
	}
	if body := e.series(id, "1h"); body["step_seconds"] != float64(60) {
		t.Fatalf("%v", body["step_seconds"])
	}
}

func TestMetricsErrors(t *testing.T) {
	e := newEnv(t)
	id, token := e.register("web-1")
	path := "/api/v1/agents/" + id + "/metrics"
	if status, _, _ := e.do("GET", path, "", nil); status != http.StatusUnauthorized {
		t.Errorf("no token: %d", status)
	}
	if status, _, _ := e.do("GET", path, token, nil); status != http.StatusUnauthorized {
		t.Errorf("agent token: %d", status)
	}
	if status, _, _ := e.do("GET", path+"?range=2d", adminToken, nil); status != http.StatusUnprocessableEntity {
		t.Errorf("unknown range: %d", status)
	}
	missing := "/api/v1/agents/00000000-0000-4000-8000-000000000000/metrics"
	if status, _, _ := e.do("GET", missing, adminToken, nil); status != http.StatusNotFound {
		t.Errorf("unknown agent: %d", status)
	}
}
