package api

import (
	"testing"
)

func TestSourceFieldsAreStoredWithoutInventoryEvents(t *testing.T) {
	e := newEnv(t)
	id, token := e.register("web-1")
	send := func(pkg map[string]any) {
		t.Helper()
		if status := e.heartbeat(token, map[string]any{"packages": []any{pkg}}); status != 204 {
			t.Fatalf("heartbeat: %d", status)
		}
	}
	send(map[string]any{"name": "libssl3", "version": "3.0.2", "arch": "amd64"})
	send(map[string]any{"name": "libssl3", "version": "3.0.2", "arch": "amd64", "source_name": "openssl", "source_version": "3.0.2-0"})

	if n := e.count("SELECT count(*) FROM inventory_events"); n != 0 {
		t.Errorf("%d inventory events, want none", n)
	}
	status, body, _ := e.do("GET", "/api/v1/agents/"+id+"/packages", adminToken, nil)
	if status != 200 {
		t.Fatalf("packages: %d", status)
	}
	pkg := body["packages"].([]any)[0].(map[string]any)
	if pkg["source_name"] != "openssl" || pkg["source_version"] != "3.0.2-0" {
		t.Errorf("package = %v", pkg)
	}
}

func TestOSIdentifiersAreAccepted(t *testing.T) {
	e := newEnv(t)
	_, token := e.register("web-1")
	h := withHostname("web-1")
	h["os_id"], h["os_version_id"] = "ubuntu", "24.04"
	if status := e.heartbeat(token, map[string]any{"host": h}); status != 204 {
		t.Errorf("heartbeat: %d", status)
	}
}

func TestVulnerabilitiesArePendingUntilScanned(t *testing.T) {
	e := newEnv(t)
	id, _ := e.register("web-1")

	status, body, _ := e.do("GET", "/api/v1/agents/"+id+"/vulnerabilities", adminToken, nil)
	list, ok := body["packages"].([]any)
	if status != 200 || body["status"] != "pending" || !ok || len(list) != 0 || body["scanned_at"] != nil || body["error"] != nil ||
		body["kev_updated_at"] != nil {
		t.Errorf("list: %d %v", status, body)
	}
	status, body, _ = e.do("GET", "/api/v1/agents/"+id, adminToken, nil)
	summary := body["agent"].(map[string]any)["vulnerabilities"].(map[string]any)
	if status != 200 || summary["status"] != "pending" || summary["total"] != float64(0) {
		t.Errorf("summary: %d %v", status, summary)
	}
	if status, _, _ := e.do("GET", "/api/v1/agents/00000000-0000-4000-8000-000000000000/vulnerabilities", adminToken, nil); status != 404 {
		t.Errorf("unknown agent: %d", status)
	}
	if status, _, _ := e.do("GET", "/api/v1/agents/"+id+"/vulnerabilities", "", nil); status != 401 {
		t.Errorf("no token: %d", status)
	}
}
