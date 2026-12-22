package api

import "testing"

// Without the catalog nothing is marked as exploited, which must not read as
// "nothing is exploited" (ADR-0006).
func TestSummarySaysWhetherTheCatalogWasLoaded(t *testing.T) {
	e := newScanEnv(t, debianRecords()...)
	id, _ := e.debian("web-1")
	e.scan(1)
	check := func(want bool) {
		t.Helper()
		status, list, _ := e.do("GET", "/api/v1/agents", adminToken, nil)
		if status != 200 {
			t.Fatalf("list: %d", status)
		}
		fleet := list["agents"].([]any)[0].(map[string]any)["vulnerabilities"].(map[string]any)
		card := e.vulnerabilities(id)["summary"].(map[string]any)
		if fleet["kev_loaded"] != want || card["kev_loaded"] != want {
			t.Errorf("kev_loaded = %v and %v, want %v", fleet["kev_loaded"], card["kev_loaded"], want)
		}
	}
	check(false)
	e.refreshKEV(true)
	check(true)
}
