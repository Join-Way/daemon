package api

import (
	"net/http"
	"testing"
	"time"
)

func upd(name, current, candidate string, security any) map[string]any {
	u := map[string]any{"name": name, "arch": "amd64", "candidate_version": candidate, "origin": "Debian:12/stable"}
	if current != "" {
		u["current_version"] = current
	}
	if security != nil {
		u["security"] = security
	}
	return u
}

func report(list ...map[string]any) map[string]any {
	if list == nil {
		list = []map[string]any{}
	}
	return map[string]any{
		"manager": "apt", "updates": list, "metadata_refreshed_at": "2026-12-13T21:04:41Z",
		"reboot_required": false, "reboot_reasons": []string{},
	}
}

func (e *env) detail(id string) (agent, updates map[string]any) {
	e.t.Helper()
	status, body, _ := e.do("GET", "/api/v1/agents/"+id, adminToken, nil)
	if status != http.StatusOK {
		e.t.Fatalf("detail: %d %v", status, body)
	}
	return body["agent"].(map[string]any), body["updates"].(map[string]any)
}

func list(v any) []map[string]any {
	var out []map[string]any
	for _, x := range v.([]any) {
		out = append(out, x.(map[string]any))
	}
	return out
}

func TestUpdateCountsAreNullUntilReported(t *testing.T) {
	e := newEnv(t)
	id, token := e.register("web-1")
	e.heartbeat(token, nil)
	for _, key := range []string{"update_count", "security_update_count", "major_update_count", "reboot_required"} {
		if v, present := e.agents()[0][key]; !present || v != nil {
			t.Errorf("%s = %v, want present and null", key, v)
		}
	}
	_, u := e.detail(id)
	if u["checked_at"] != nil || len(u["updates"].([]any)) != 0 || len(u["reboot_reasons"].([]any)) != 0 {
		t.Fatalf("%v", u)
	}
}

func TestUpdatesReportIsStoredAndSummarized(t *testing.T) {
	e := newEnv(t)
	id, token := e.register("web-1")
	r := report(
		upd("bash", "5.2.15-2+b2", "5.2.15-2+b13", false),
		upd("nodejs", "18.19.0-1nodesource1", "20.11.0-1nodesource1", false),
		upd("libc6", "2.36-9", "2.36-9+deb12u15", true),
		upd("libdb5.3t64", "", "5.3.28+dfsg2-7", nil),
	)
	r["reboot_required"] = true
	r["reboot_reasons"] = []string{"linux-image-6.1.0-41-amd64"}
	if status := e.heartbeat(token, map[string]any{"updates": r}); status != http.StatusNoContent {
		t.Fatalf("heartbeat: %d", status)
	}

	a := e.agents()[0]
	if a["update_count"] != float64(4) || a["security_update_count"] != float64(1) ||
		a["major_update_count"] != float64(1) || a["reboot_required"] != true {
		t.Fatalf("summary: %v", a)
	}

	agent, u := e.detail(id)
	if agent["hostname"] != "web-1" || agent["update_count"] != float64(4) {
		t.Fatalf("agent: %v", agent)
	}
	if u["manager"] != "apt" || u["error"] != nil || u["metadata_refreshed_at"] != "2026-12-13T21:04:41Z" ||
		u["checked_at"] == nil || u["listed_at"] != u["checked_at"] || u["reboot_required"] != true ||
		u["reboot_required_since"] == nil {
		t.Fatalf("status: %v", u)
	}
	if r := u["reboot_reasons"].([]any); len(r) != 1 || r[0] != "linux-image-6.1.0-41-amd64" {
		t.Fatalf("reasons: %v", r)
	}
	items := list(u["updates"])
	var names []string
	for _, it := range items {
		names = append(names, it["name"].(string))
	}
	if want := []string{"libc6", "bash", "libdb5.3t64", "nodejs"}; len(names) != 4 ||
		names[0] != want[0] || names[1] != want[1] || names[2] != want[2] || names[3] != want[3] {
		t.Fatalf("order %v, want security first, then by name: %v", names, want)
	}
	if items[3]["major"] != true || items[0]["major"] != false {
		t.Errorf("major: %v", items)
	}
	if v, present := items[2]["current_version"]; !present || v != nil {
		t.Errorf("new package current_version = %v", v)
	}
	if v, present := items[2]["security"]; !present || v != nil {
		t.Errorf("unknown security = %v, want null", v)
	}
}

func TestReportKeepsFirstSeenOfPendingUpdates(t *testing.T) {
	e := newEnv(t)
	id, token := e.register("web-1")
	e.heartbeat(token, map[string]any{"updates": report(
		upd("libc6", "2.36-9", "2.36-9+deb12u14", true),
		upd("bash", "5.2.15-2+b2", "5.2.15-2+b13", false),
	)})
	old := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	e.exec("UPDATE package_updates SET first_seen_at = $1", old)

	// libc6 got a newer candidate, bash was upgraded, curl is new.
	e.heartbeat(token, map[string]any{"updates": report(
		upd("libc6", "2.36-9", "2.36-9+deb12u15", true),
		upd("curl", "7.88.1-10", "7.88.1-10+deb12u14", true),
	)})
	_, u := e.detail(id)
	items := list(u["updates"])
	if len(items) != 2 {
		t.Fatalf("%v", items)
	}
	byName := map[string]map[string]any{}
	for _, it := range items {
		byName[it["name"].(string)] = it
	}
	if byName["libc6"]["first_seen_at"] != "2026-12-01T00:00:00Z" || byName["libc6"]["candidate_version"] != "2.36-9+deb12u15" {
		t.Errorf("libc6: %v", byName["libc6"])
	}
	if byName["curl"]["first_seen_at"] == "2026-12-01T00:00:00Z" {
		t.Errorf("curl is new but kept an old first_seen_at: %v", byName["curl"])
	}
}

func TestFailedCheckKeepsThePreviousList(t *testing.T) {
	e := newEnv(t)
	id, token := e.register("web-1")
	e.heartbeat(token, map[string]any{"updates": report(upd("libc6", "2.36-9", "2.36-9+deb12u15", true))})
	_, before := e.detail(id)

	failed := report()
	failed["error"] = "apt-get: exit status 100: E: Could not open lock file"
	if status := e.heartbeat(token, map[string]any{"updates": failed}); status != http.StatusNoContent {
		t.Fatalf("heartbeat: %d", status)
	}
	_, after := e.detail(id)
	if after["error"] != failed["error"] || after["listed_at"] != before["listed_at"] || len(after["updates"].([]any)) != 1 {
		t.Fatalf("after a failed check: %v", after)
	}

	// The next good report clears the error.
	e.heartbeat(token, map[string]any{"updates": report()})
	if _, u := e.detail(id); u["error"] != nil || len(u["updates"].([]any)) != 0 || e.agents()[0]["update_count"] != float64(0) {
		t.Fatalf("after recovery: %v", u)
	}
}

func TestRebootRequiredSince(t *testing.T) {
	e := newEnv(t)
	id, token := e.register("web-1")
	needs := report()
	needs["reboot_required"] = true
	e.heartbeat(token, map[string]any{"updates": needs})
	e.exec("UPDATE agents SET reboot_required_since = '2026-12-01T00:00:00Z'")

	e.heartbeat(token, map[string]any{"updates": needs})
	if _, u := e.detail(id); u["reboot_required_since"] != "2026-12-01T00:00:00Z" {
		t.Fatalf("since moved while the reboot stayed pending: %v", u["reboot_required_since"])
	}
	unknown := report()
	unknown["reboot_required"] = nil
	e.heartbeat(token, map[string]any{"updates": unknown})
	if _, u := e.detail(id); u["reboot_required"] != nil || u["reboot_required_since"] != nil {
		t.Fatalf("unknown: %v", u)
	}
}

func TestDuplicateUpdatesDoNotFailTheHeartbeat(t *testing.T) {
	e := newEnv(t)
	id, token := e.register("web-1")
	r := report(upd("bash", "1", "2", false), upd("bash", "1", "3", false))
	if status := e.heartbeat(token, map[string]any{"updates": r}); status != http.StatusNoContent {
		t.Fatalf("heartbeat: %d", status)
	}
	if _, u := e.detail(id); len(u["updates"].([]any)) != 1 || list(u["updates"])[0]["candidate_version"] != "3" {
		t.Fatalf("%v", u["updates"])
	}
}

func TestUpdatesReportIsValidated(t *testing.T) {
	e := newEnv(t)
	_, token := e.register("web-1")
	for name, r := range map[string]map[string]any{
		"no manager":      {"updates": []any{}},
		"no updates":      {"manager": "apt"},
		"unknown field":   {"manager": "apt", "updates": []any{}, "shell": "rm -rf /"},
		"empty candidate": {"manager": "apt", "updates": []any{map[string]any{"name": "a", "candidate_version": ""}}},
	} {
		if status := e.heartbeat(token, map[string]any{"updates": r}); status != http.StatusUnprocessableEntity {
			t.Errorf("%s: %d, want 422", name, status)
		}
	}
}

func TestAgentPackagesAndEvents(t *testing.T) {
	e := newEnv(t)
	id, token := e.register("web-1")
	pkg := func(name, version string) map[string]any {
		return map[string]any{"name": name, "version": version, "arch": "amd64"}
	}
	e.heartbeat(token, map[string]any{"packages": []any{pkg("bash", "5.1"), pkg("curl", "7.88")}})
	e.heartbeat(token, map[string]any{"packages": []any{pkg("bash", "5.2"), pkg("zsh", "5.9")}})

	status, body, _ := e.do("GET", "/api/v1/agents/"+id+"/packages", adminToken, nil)
	if status != http.StatusOK || len(body["packages"].([]any)) != 2 || body["updated_at"] == nil {
		t.Fatalf("packages: %d %v", status, body)
	}
	if p := list(body["packages"])[1]; p["name"] != "zsh" || p["version"] != "5.9" || p["arch"] != "amd64" {
		t.Fatalf("package: %v", p)
	}

	status, body, _ = e.do("GET", "/api/v1/agents/"+id+"/inventory-events", adminToken, nil)
	if status != http.StatusOK || len(body["events"].([]any)) != 3 {
		t.Fatalf("events: %d %v", status, body)
	}
	status, body, _ = e.do("GET", "/api/v1/agents/"+id+"/inventory-events?limit=1", adminToken, nil)
	if status != http.StatusOK || len(body["events"].([]any)) != 1 {
		t.Fatalf("limit: %d %v", status, body)
	}
	if status, _, _ := e.do("GET", "/api/v1/agents/"+id+"/inventory-events?limit=0", adminToken, nil); status != http.StatusUnprocessableEntity {
		t.Errorf("limit=0: %d", status)
	}
}

func TestAgentDetailEndpointsNeedAdminAndAnAgent(t *testing.T) {
	e := newEnv(t)
	id, token := e.register("web-1")
	missing := "00000000-0000-4000-8000-000000000000"
	for _, suffix := range []string{"", "/packages", "/inventory-events"} {
		if status, _, _ := e.do("GET", "/api/v1/agents/"+id+suffix, token, nil); status != http.StatusUnauthorized {
			t.Errorf("%s with an agent token: %d", suffix, status)
		}
		if status, _, _ := e.do("GET", "/api/v1/agents/"+missing+suffix, adminToken, nil); status != http.StatusNotFound {
			t.Errorf("%s of an unknown agent: %d", suffix, status)
		}
	}
}

func TestSecurityCountIsUnknownWithoutSecurityData(t *testing.T) {
	e := newEnv(t)
	_, token := e.register("web-1")
	r := report(upd("busybox", "1.36.1-r28", "1.36.1-r31", nil))
	r["manager"] = "apk"
	e.heartbeat(token, map[string]any{"updates": r})
	a := e.agents()[0]
	if v, present := a["security_update_count"]; !present || v != nil || a["update_count"] != float64(1) {
		t.Fatalf("%v", a)
	}
	// No updates at all: zero security updates is a fact, not a guess.
	r = report()
	r["manager"] = "apk"
	e.heartbeat(token, map[string]any{"updates": r})
	if a := e.agents()[0]; a["security_update_count"] != float64(0) {
		t.Fatalf("%v", a)
	}
}
