package api

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/join-way/daemon/server/internal/auth"
	"github.com/join-way/daemon/server/internal/config"
	"github.com/join-way/daemon/server/internal/dbtest"
)

const (
	enrollToken = "test-enroll-token-0123456789"
	adminToken  = "test-admin-token-0123456789"
)

var (
	host = map[string]any{
		"hostname": "web-1", "os": "Ubuntu 24.04.1 LTS", "kernel": "6.8.0-45-generic",
		"arch": "amd64", "agent_version": "0.1.0",
	}
	metrics = map[string]any{
		"uptime_seconds": 3600, "load1": 0.42, "cpu_count": 4,
		"mem_total_bytes": 8_000_000_000, "mem_available_bytes": 6_000_000_000,
		"disk_total_bytes": 100_000_000_000, "disk_free_bytes": 40_000_000_000,
	}
)

type env struct {
	t      *testing.T
	pool   *pgxpool.Pool
	url    string
	server *Server
}

func testConfig() config.Config {
	return config.Config{
		EnrollToken: enrollToken, AdminToken: adminToken, OfflineAfter: 90 * time.Second,
		CheckFailuresToDown: 2, CertWarnDays: 14, DomainWarnDays: 30, AlertLanguage: "en", VulnScan: true,
	}
}

// testConfigForAlerts is what alert evaluation and retention are run with.
func testConfigForAlerts() config.Config {
	c := testConfig()
	c.SecurityUpdateWarnDays, c.RebootWarnDays, c.DiskWarnPct, c.DiskCritPct = 3, 7, 80, 90
	return c
}

func newEnv(t *testing.T) *env {
	t.Helper()
	return newEnvAt(t, nil)
}

// newEnvAt runs the server on the given clock; nil is the real one.
func newEnvAt(t *testing.T, now func() time.Time) *env {
	t.Helper()
	pool := dbtest.Pool(t)
	s := &Server{Pool: pool, Config: testConfig(), Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Now: now}
	web := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("spa")) })
	h, err := NewHandler(s, web)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	return &env{t: t, pool: pool, url: srv.URL, server: s}
}

// do sends a request; body may be nil, a string (sent raw) or a value (sent as JSON).
func (e *env) do(method, path, token string, body any) (int, map[string]any, http.Header) {
	e.t.Helper()
	var r io.Reader
	switch b := body.(type) {
	case nil:
	case string:
		r = strings.NewReader(b)
	default:
		data, err := json.Marshal(b)
		if err != nil {
			e.t.Fatal(err)
		}
		r = bytes.NewReader(data)
	}
	req, err := http.NewRequest(method, e.url+path, r)
	if err != nil {
		e.t.Fatal(err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	raw, _ := io.ReadAll(resp.Body)
	var out map[string]any
	if len(raw) > 0 && strings.HasPrefix(resp.Header.Get("Content-Type"), "application/json") {
		if err := json.Unmarshal(raw, &out); err != nil {
			e.t.Fatalf("%s %s: bad JSON %q", method, path, raw)
		}
	}
	return resp.StatusCode, out, resp.Header
}

func (e *env) exec(sql string, args ...any) {
	e.t.Helper()
	if _, err := e.pool.Exec(context.Background(), sql, args...); err != nil {
		e.t.Fatal(err)
	}
}

func (e *env) count(sql string, args ...any) int {
	e.t.Helper()
	var n int
	if err := e.pool.QueryRow(context.Background(), sql, args...).Scan(&n); err != nil {
		e.t.Fatal(err)
	}
	return n
}

func withHostname(name string) map[string]any {
	h := map[string]any{}
	for k, v := range host {
		h[k] = v
	}
	h["hostname"] = name
	return h
}

func (e *env) register(hostname string) (id, token string) {
	e.t.Helper()
	status, body, _ := e.do("POST", "/api/v1/agents/register", "", map[string]any{
		"enroll_token": enrollToken, "host": withHostname(hostname),
	})
	if status != http.StatusCreated {
		e.t.Fatalf("register: %d %v", status, body)
	}
	return body["agent_id"].(string), body["agent_token"].(string)
}

func (e *env) heartbeat(token string, extra map[string]any) int {
	e.t.Helper()
	body := map[string]any{"host": host, "metrics": metrics}
	for k, v := range extra {
		body[k] = v
	}
	status, _, _ := e.do("POST", "/api/v1/agents/heartbeat", token, body)
	return status
}

func (e *env) agents() []map[string]any {
	e.t.Helper()
	status, body, _ := e.do("GET", "/api/v1/agents", adminToken, nil)
	if status != http.StatusOK {
		e.t.Fatalf("list: %d %v", status, body)
	}
	var out []map[string]any
	for _, a := range body["agents"].([]any) {
		out = append(out, a.(map[string]any))
	}
	return out
}

// --- register ---------------------------------------------------------------------

func TestRegisterReturnsPrefixedTokenAndStoresOnlyHash(t *testing.T) {
	e := newEnv(t)
	id, token := e.register("web-1")
	if !strings.HasPrefix(token, auth.AgentTokenPrefix) || len(token) < 40 {
		t.Fatalf("token %q", token)
	}
	var stored string
	if err := e.pool.QueryRow(context.Background(), "SELECT token_hash FROM agents WHERE id = $1", id).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	if stored != auth.HashToken(token) || strings.Contains(stored, token) {
		t.Fatalf("stored %q", stored)
	}
}

func TestRegisterRejectsWrongEnrollToken(t *testing.T) {
	e := newEnv(t)
	status, body, hdr := e.do("POST", "/api/v1/agents/register", "", map[string]any{"enroll_token": "wrong-token-0123456789", "host": host})
	if status != http.StatusUnauthorized || body["detail"] != "invalid enrollment token" || hdr.Get("WWW-Authenticate") != "Bearer" {
		t.Fatalf("%d %v %v", status, body, hdr)
	}
	if e.count("SELECT count(*) FROM agents") != 0 {
		t.Fatal("agent created with a wrong enrollment token")
	}
}

func TestRegisterRejectsUnknownFields(t *testing.T) {
	e := newEnv(t)
	status, body, _ := e.do("POST", "/api/v1/agents/register", "", map[string]any{
		"enroll_token": enrollToken, "host": host, "operator_keys": []string{"evil"},
	})
	if status != http.StatusUnprocessableEntity {
		t.Fatalf("%d %v", status, body)
	}
}

func TestRegisterRejectsMalformedJSON(t *testing.T) {
	e := newEnv(t)
	if status, _, _ := e.do("POST", "/api/v1/agents/register", "", `{"enroll_token": `); status != http.StatusUnprocessableEntity {
		t.Fatalf("status %d", status)
	}
}

func TestEachRegistrationGetsDistinctIdentity(t *testing.T) {
	e := newEnv(t)
	id1, tok1 := e.register("web-1")
	id2, tok2 := e.register("web-1")
	if id1 == id2 || tok1 == tok2 {
		t.Fatal("identities repeat")
	}
}

// --- heartbeat --------------------------------------------------------------------

func TestHeartbeatRequiresAgentToken(t *testing.T) {
	e := newEnv(t)
	status, body, hdr := e.do("POST", "/api/v1/agents/heartbeat", "", map[string]any{"host": host, "metrics": metrics})
	if status != http.StatusUnauthorized || body["detail"] != "agent token required" || hdr.Get("WWW-Authenticate") != "Bearer" {
		t.Fatalf("%d %v", status, body)
	}
}

func TestHeartbeatWithUnknownTokenIs401(t *testing.T) {
	e := newEnv(t)
	if got := e.heartbeat(auth.AgentTokenPrefix+"forged-token-value", nil); got != http.StatusUnauthorized {
		t.Fatalf("status %d", got)
	}
}

func TestAdminTokenIsNotAnAgentToken(t *testing.T) {
	e := newEnv(t)
	if got := e.heartbeat(adminToken, nil); got != http.StatusUnauthorized {
		t.Fatalf("status %d", got)
	}
}

func TestHeartbeatUpdatesDashboard(t *testing.T) {
	e := newEnv(t)
	_, token := e.register("web-1")
	pkgs := []map[string]any{{"name": "openssl", "version": "3.0.13", "arch": "amd64"}, {"name": "bash", "version": "5.2"}}
	if got := e.heartbeat(token, map[string]any{"packages": pkgs, "capabilities": map[string]any{"auth_logs": "journald", "port_owners": false, "packages": "dpkg"}}); got != http.StatusNoContent {
		t.Fatalf("heartbeat %d", got)
	}
	agents := e.agents()
	if len(agents) != 1 {
		t.Fatalf("%d agents", len(agents))
	}
	a := agents[0]
	lm := a["last_metrics"].(map[string]any)
	if a["status"] != "online" || a["os"] != "Ubuntu 24.04.1 LTS" || a["package_count"] != float64(2) ||
		lm["cpu_count"] != float64(4) || lm["load1"] != 0.42 || lm["received_at"] == nil ||
		a["capabilities"].(map[string]any)["auth_logs"] != "journald" || a["packages_updated_at"] == nil {
		t.Fatalf("%v", a)
	}
	if _, present := a["packages"]; present {
		t.Fatal("the dashboard list must not carry package lists")
	}
	if e.count("SELECT count(*) FROM heartbeats") != 1 {
		t.Fatal("heartbeat row missing")
	}
}

func TestHeartbeatWithoutPackagesKeepsInventory(t *testing.T) {
	e := newEnv(t)
	_, token := e.register("web-1")
	e.heartbeat(token, map[string]any{"packages": []map[string]any{{"name": "bash", "version": "5"}}})
	if got := e.heartbeat(token, map[string]any{"packages": nil}); got != http.StatusNoContent {
		t.Fatalf("status %d", got)
	}
	e.heartbeat(token, nil)
	if e.agents()[0]["package_count"] != float64(1) {
		t.Fatal("inventory lost")
	}
}

func TestHeartbeatRejectsInvalidBodies(t *testing.T) {
	e := newEnv(t)
	_, token := e.register("web-1")
	negative := map[string]any{}
	for k, v := range metrics {
		negative[k] = v
	}
	negative["load1"] = -1
	cases := map[string]map[string]any{
		"negative metric":  {"host": host, "metrics": negative},
		"missing metrics":  {"host": host},
		"unknown field":    {"host": host, "metrics": metrics, "operator_keys": []string{}},
		"long cap key":     {"host": host, "metrics": metrics, "capabilities": map[string]any{strings.Repeat("k", 65): true}},
		"object cap value": {"host": host, "metrics": metrics, "capabilities": map[string]any{"x": map[string]any{}}},
	}
	for name, body := range cases {
		if status, resp, _ := e.do("POST", "/api/v1/agents/heartbeat", token, body); status != http.StatusUnprocessableEntity {
			t.Errorf("%s: %d %v", name, status, resp)
		}
	}
}

func TestHeartbeatBodyIsCapped(t *testing.T) {
	e := newEnv(t)
	_, token := e.register("web-1")
	huge := `{"host": {"hostname": "` + strings.Repeat("a", maxBodyHeartbeat) + `"}}`
	if status, _, _ := e.do("POST", "/api/v1/agents/heartbeat", token, huge); status != http.StatusRequestEntityTooLarge {
		t.Fatalf("status %d", status)
	}
}

func TestInventoryChangesBecomeEvents(t *testing.T) {
	e := newEnv(t)
	id, token := e.register("web-1")
	e.heartbeat(token, map[string]any{"packages": []map[string]any{
		{"name": "openssl", "version": "3.0.13-0ubuntu3.3", "arch": "amd64"},
		{"name": "telnet", "version": "0.17-44", "arch": "amd64"},
	}})
	if e.count("SELECT count(*) FROM inventory_events") != 0 {
		t.Fatal("the first snapshot is a baseline, not 'added' events")
	}
	e.heartbeat(token, map[string]any{"packages": []map[string]any{
		{"name": "openssl", "version": "3.0.13-0ubuntu3.4", "arch": "amd64"},
		{"name": "nginx", "version": "1.24.0-2ubuntu7", "arch": "amd64"},
	}})
	rows, err := e.pool.Query(context.Background(),
		"SELECT action, name, coalesce(old_version, '-'), coalesce(new_version, '-') FROM inventory_events WHERE agent_id = $1 ORDER BY name", id)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for rows.Next() {
		var a, n, o, nv string
		if err := rows.Scan(&a, &n, &o, &nv); err != nil {
			t.Fatal(err)
		}
		got = append(got, strings.Join([]string{a, n, o, nv}, " "))
	}
	want := []string{
		"added nginx - 1.24.0-2ubuntu7",
		"changed openssl 3.0.13-0ubuntu3.3 3.0.13-0ubuntu3.4",
		"removed telnet 0.17-44 -",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("got\n%s", strings.Join(got, "\n"))
	}
}

// --- liveness ---------------------------------------------------------------------

func TestAgentGoesOfflineAfterThreshold(t *testing.T) {
	e := newEnv(t)
	id, token := e.register("web-1")
	e.heartbeat(token, nil)
	e.exec("UPDATE agents SET last_seen_at = now() - interval '91 seconds' WHERE id = $1", id)
	if got := e.agents()[0]["status"]; got != "offline" {
		t.Fatalf("status %v", got)
	}
}

func TestRegisteredButNeverSeenIsOffline(t *testing.T) {
	e := newEnv(t)
	e.register("web-1")
	a := e.agents()[0]
	if a["status"] != "offline" || a["last_metrics"] != nil || a["last_seen_at"] != nil {
		t.Fatalf("%v", a)
	}
	for _, key := range []string{"last_metrics", "last_seen_at", "package_count", "packages_updated_at"} {
		if _, present := a[key]; !present {
			t.Errorf("%s must be present (as null)", key)
		}
	}
}

func TestStatusDoesNotDependOnHeartbeatsTable(t *testing.T) {
	e := newEnv(t)
	_, token := e.register("web-1")
	e.heartbeat(token, nil)
	e.exec("DELETE FROM heartbeats")
	a := e.agents()[0]
	if a["status"] != "online" || a["last_metrics"].(map[string]any)["cpu_count"] != float64(4) {
		t.Fatalf("%v", a)
	}
}

func TestDashboardToleratesOldMetricsJSON(t *testing.T) {
	e := newEnv(t)
	id, token := e.register("web-1")
	e.heartbeat(token, nil)
	e.exec(`UPDATE agents SET last_metrics = last_metrics || '{"retired_metric": 1}' WHERE id = $1`, id)
	if e.agents()[0]["last_metrics"].(map[string]any)["cpu_count"] != float64(4) {
		t.Fatal("old metrics JSON broke the list")
	}
}

// --- tasks and admin ----------------------------------------------------------------

func TestTasksIsEmptyForNow(t *testing.T) {
	e := newEnv(t)
	_, token := e.register("web-1")
	status, body, _ := e.do("GET", "/api/v1/agents/tasks", token, nil)
	tasks, ok := body["tasks"].([]any)
	if status != http.StatusOK || !ok || len(tasks) != 0 {
		t.Fatalf("%d %v", status, body)
	}
	if status, _, _ := e.do("GET", "/api/v1/agents/tasks", "", nil); status != http.StatusUnauthorized {
		t.Fatalf("without token: %d", status)
	}
}

func TestListRequiresAdminToken(t *testing.T) {
	e := newEnv(t)
	_, token := e.register("web-1")
	for _, tok := range []string{"", token, strings.Repeat("x", len(adminToken)), enrollToken} {
		if status, _, _ := e.do("GET", "/api/v1/agents", tok, nil); status != http.StatusUnauthorized {
			t.Errorf("token %q: %d", tok, status)
		}
	}
}

func TestListIsSortedByHostname(t *testing.T) {
	e := newEnv(t)
	for _, n := range []string{"db-1", "app-2", "app-1"} {
		e.register(n)
	}
	var got []string
	for _, a := range e.agents() {
		got = append(got, a["hostname"].(string))
	}
	if strings.Join(got, ",") != "app-1,app-2,db-1" {
		t.Fatalf("%v", got)
	}
}

func TestDeleteAgent(t *testing.T) {
	e := newEnv(t)
	id, token := e.register("web-1")
	e.exec(`INSERT INTO alerts (key, kind, severity, subject, opened_at) VALUES ($1, 'agent_offline', 'critical', 'web-1', now())`, "agent_offline:"+id)
	e.exec(`INSERT INTO alerts (key, kind, severity, subject, opened_at) VALUES ($1, 'reboot_required', 'warning', 'web-1', now())`, "reboot_required:"+id)
	e.exec(`INSERT INTO alerts (key, kind, severity, subject, opened_at) VALUES ($1, 'disk_usage', 'warning', 'web-1', now())`, "disk_usage:"+id)
	if status, _, _ := e.do("DELETE", "/api/v1/agents/"+id, token, nil); status != http.StatusUnauthorized {
		t.Fatalf("agent deleted itself: %d", status)
	}
	if status, _, _ := e.do("DELETE", "/api/v1/agents/"+id, adminToken, nil); status != http.StatusNoContent {
		t.Fatalf("delete: %d", status)
	}
	if e.count("SELECT count(*) FROM alerts") != 0 {
		t.Fatal("alerts of a deleted agent must be dropped")
	}
	if got := e.heartbeat(token, nil); got != http.StatusUnauthorized {
		t.Fatalf("token of a deleted agent still works: %d", got)
	}
	if status, body, _ := e.do("DELETE", "/api/v1/agents/"+id, adminToken, nil); status != http.StatusNotFound || body["detail"] != "agent not found" {
		t.Fatalf("second delete: %d %v", status, body)
	}
	if status, _, _ := e.do("DELETE", "/api/v1/agents/not-a-uuid", adminToken, nil); status != http.StatusUnprocessableEntity {
		t.Fatalf("bad id: %d", status)
	}
}

// --- routing ------------------------------------------------------------------------

func TestHealthz(t *testing.T) {
	e := newEnv(t)
	status, body, _ := e.do("GET", "/healthz", "", nil)
	if status != http.StatusOK || body["status"] != "ok" {
		t.Fatalf("%d %v", status, body)
	}
}

func TestUnknownAPIPathsAreJSON404(t *testing.T) {
	e := newEnv(t)
	status, body, _ := e.do("GET", "/api/v1/nope", adminToken, nil)
	if status != http.StatusNotFound || body["detail"] != "not found" {
		t.Fatalf("%d %v", status, body)
	}
	if status, _, _ := e.do("PUT", "/api/v1/agents", adminToken, nil); status != http.StatusMethodNotAllowed {
		t.Fatalf("PUT: %d", status)
	}
}

func TestOtherPathsGoToTheWebUI(t *testing.T) {
	e := newEnv(t)
	resp, err := http.Get(e.url + "/servers/web-1")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if string(b) != "spa" {
		t.Fatalf("got %q", b)
	}
}

func TestSpecIsServedAsIs(t *testing.T) {
	e := newEnv(t)
	resp, err := http.Get(e.url + "/openapi.yaml")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if !bytes.Equal(b, Spec) || !strings.HasPrefix(resp.Header.Get("Content-Type"), "application/yaml") {
		t.Fatal("spec differs from the embedded file")
	}
}

// --- checks and alerts ----------------------------------------------------------------

func TestChecksAPIRequiresAdmin(t *testing.T) {
	e := newEnv(t)
	_, agentToken := e.register("web-1")
	for _, tok := range []string{"", agentToken, enrollToken} {
		if status, _, _ := e.do("GET", "/api/v1/checks", tok, nil); status != http.StatusUnauthorized {
			t.Errorf("list with %q: %d", tok, status)
		}
		if status, _, _ := e.do("POST", "/api/v1/checks", tok, map[string]any{"name": "x", "url": "https://x.test"}); status != http.StatusUnauthorized {
			t.Errorf("create with %q: %d", tok, status)
		}
		if status, _, _ := e.do("GET", "/api/v1/alerts", tok, nil); status != http.StatusUnauthorized {
			t.Errorf("alerts with %q: %d", tok, status)
		}
	}
	if e.count("SELECT count(*) FROM checks") != 0 {
		t.Fatal("a check was created without the admin token")
	}
}

func TestCreateCheckValidates(t *testing.T) {
	e := newEnv(t)
	for _, body := range []map[string]any{
		{"name": "x", "url": "ftp://example.com"},
		{"name": "x", "url": "not a url"},
		{"name": "x", "url": "https://"},
		{"name": "x", "url": "https://user:pass@example.com/"},
		{"name": "x", "url": "https://example.com", "interval_seconds": 5},
		{"name": "x", "url": "https://example.com", "interval_seconds": 3601},
		{"name": "", "url": "https://example.com"},
		{"name": "   ", "url": "https://example.com"},
		{"name": "x", "url": "https://example.com", "status": "up"},
	} {
		if status, resp, _ := e.do("POST", "/api/v1/checks", adminToken, body); status != http.StatusUnprocessableEntity {
			t.Errorf("%v: %d %v", body, status, resp)
		} else if _, ok := resp["detail"].(string); !ok {
			t.Errorf("%v: detail is not a string: %v", body, resp)
		}
	}
}

func TestCreateAndListCheck(t *testing.T) {
	e := newEnv(t)
	status, c, _ := e.do("POST", "/api/v1/checks", adminToken, map[string]any{"name": "  Shop  ", "url": "HTTPS://Shop.Example.COM"})
	if status != http.StatusCreated {
		t.Fatalf("%d %v", status, c)
	}
	if c["name"] != "Shop" || c["url"] != "https://shop.example.com/" || c["interval_seconds"] != float64(60) ||
		c["status"] != "pending" || c["uptime_24h"] != nil {
		t.Fatalf("%v", c)
	}
	if _, present := c["uptime_24h"]; !present {
		t.Fatal("uptime_24h must be present (as null)")
	}
	_, list, _ := e.do("GET", "/api/v1/checks", adminToken, nil)
	if checks := list["checks"].([]any); len(checks) != 1 || checks[0].(map[string]any)["id"] != c["id"] {
		t.Fatalf("%v", list)
	}
}

func TestDeleteCheckDropsItsAlerts(t *testing.T) {
	e := newEnv(t)
	_, c, _ := e.do("POST", "/api/v1/checks", adminToken, map[string]any{"name": "Shop", "url": "https://shop.example.com/"})
	id := c["id"].(string)
	for _, kind := range []string{"site_down", "cert_expiring", "domain_expiring"} {
		e.exec(`INSERT INTO alerts (key, kind, severity, subject, opened_at) VALUES ($1, $2, 'critical', 'Shop', now())`, kind+":"+id, kind)
	}
	e.exec(`INSERT INTO alerts (key, kind, severity, subject, opened_at) VALUES ('agent_offline:other', 'agent_offline', 'critical', 'web-1', now())`)
	if status, _, _ := e.do("DELETE", "/api/v1/checks/"+id, adminToken, nil); status != http.StatusNoContent {
		t.Fatalf("delete: %d", status)
	}
	if n := e.count("SELECT count(*) FROM alerts"); n != 1 {
		t.Fatalf("%d alerts left; only the unrelated one should stay", n)
	}
	if status, body, _ := e.do("DELETE", "/api/v1/checks/"+id, adminToken, nil); status != http.StatusNotFound || body["detail"] != "check not found" {
		t.Fatalf("second delete: %d %v", status, body)
	}
}

func TestListAlerts(t *testing.T) {
	e := newEnv(t)
	e.exec(`INSERT INTO alerts (key, kind, severity, subject, opened_at) VALUES ('site_down:a', 'site_down', 'critical', 'Open', now())`)
	e.exec(`INSERT INTO alerts (key, kind, severity, subject, opened_at, resolved_at) VALUES ('site_down:b', 'site_down', 'critical', 'Closed', now() - interval '1 hour', now())`)
	subjects := func(query string) []string {
		status, body, _ := e.do("GET", "/api/v1/alerts"+query, adminToken, nil)
		if status != http.StatusOK || body["telegram_enabled"] != false {
			t.Fatalf("%s: %d %v", query, status, body)
		}
		var out []string
		for _, a := range body["alerts"].([]any) {
			out = append(out, a.(map[string]any)["subject"].(string))
		}
		return out
	}
	if got := subjects(""); strings.Join(got, ",") != "Open" {
		t.Errorf("default is open only: %v", got)
	}
	if got := subjects("?open_only=false"); strings.Join(got, ",") != "Open,Closed" {
		t.Errorf("all, newest first: %v", got)
	}
	if status, _, _ := e.do("GET", "/api/v1/alerts?open_only=maybe", adminToken, nil); status != http.StatusUnprocessableEntity {
		t.Errorf("bad bool: %d", status)
	}
}
