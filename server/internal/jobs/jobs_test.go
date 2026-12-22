package jobs

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/join-way/daemon/server/internal/alerts"
	"github.com/join-way/daemon/server/internal/checks"
	"github.com/join-way/daemon/server/internal/config"
	"github.com/join-way/daemon/server/internal/db"
	"github.com/join-way/daemon/server/internal/dbtest"
)

const botToken = "123456:telegram-bot-token-for-tests"

var (
	certExpiry   = time.Date(2027, 3, 1, 12, 0, 0, 0, time.UTC)
	domainExpiry = time.Date(2027, 8, 13, 4, 0, 0, 0, time.UTC)
	quiet        = slog.New(slog.NewTextHandler(io.Discard, nil))
)

func testConfig() config.Config {
	return config.Config{
		OfflineAfter: 90 * time.Second, CheckFailuresToDown: 2, CertWarnDays: 14, DomainWarnDays: 30,
		SecurityUpdateWarnDays: 3, RebootWarnDays: 7, DiskWarnPct: 80, DiskCritPct: 90,
		AlertLanguage: "ru", RetentionRawDays: 7, RetentionCheckResultsDays: 30,
		Retention5mDays: 90, Retention1hDays: 730, RetentionInventoryDays: 365,
	}
}

// fakeProbes counts calls and answers from fields the test sets.
type fakeProbes struct {
	mu          sync.Mutex
	httpOK      bool
	certCalls   int
	domainCalls []string
	certErr     error
	domainErr   error
}

func (f *fakeProbes) probes() Probes {
	return Probes{
		HTTP: func(context.Context, string) checks.HTTPResult {
			f.mu.Lock()
			defer f.mu.Unlock()
			if f.httpOK {
				s, l := 200, 42
				return checks.HTTPResult{OK: true, Status: &s, LatencyMS: &l}
			}
			s, l, e := 502, 40, "HTTP 502"
			return checks.HTTPResult{Status: &s, LatencyMS: &l, Error: &e}
		},
		CertExpiry: func(context.Context, string) (time.Time, error) {
			f.mu.Lock()
			defer f.mu.Unlock()
			f.certCalls++
			return certExpiry, f.certErr
		},
		DomainExpiry: func(_ context.Context, d string) (time.Time, error) {
			f.mu.Lock()
			defer f.mu.Unlock()
			f.domainCalls = append(f.domainCalls, d)
			return domainExpiry, f.domainErr
		},
	}
}

type tenv struct {
	t     *testing.T
	pool  *pgxpool.Pool
	q     *db.Queries
	fake  *fakeProbes
	ctx   context.Context
	clock time.Time
}

func newTEnv(t *testing.T) *tenv {
	pool := dbtest.Pool(t)
	return &tenv{t: t, pool: pool, q: db.New(pool), fake: &fakeProbes{httpOK: true}, ctx: context.Background(), clock: time.Now().UTC()}
}

func (e *tenv) exec(sql string, args ...any) {
	e.t.Helper()
	if _, err := e.pool.Exec(e.ctx, sql, args...); err != nil {
		e.t.Fatal(err)
	}
}

func (e *tenv) addCheck(url string) uuid.UUID {
	e.t.Helper()
	c, err := e.q.CreateCheck(e.ctx, db.CreateCheckParams{Name: "Shop", Url: url, IntervalSeconds: 60})
	if err != nil {
		e.t.Fatal(err)
	}
	return c.ID
}

// runDue claims every due check and runs it, as the River workers would.
func (e *tenv) runDue() int {
	e.t.Helper()
	ids, err := e.q.ClaimDueChecks(e.ctx, 100)
	if err != nil {
		e.t.Fatal(err)
	}
	for _, id := range ids {
		e.clock = e.clock.Add(time.Second)
		if err := RunCheck(e.ctx, e.pool, e.fake.probes(), 2, id, e.clock); err != nil {
			e.t.Fatal(err)
		}
	}
	return len(ids)
}

func (e *tenv) makeDue() { e.exec("UPDATE checks SET next_run_at = now() - interval '1 second'") }

func (e *tenv) check(id uuid.UUID) db.Check {
	e.t.Helper()
	c, err := e.q.GetCheck(e.ctx, id)
	if err != nil {
		e.t.Fatal(err)
	}
	return c
}

func (e *tenv) uptime(id uuid.UUID) float64 {
	e.t.Helper()
	rows, err := e.q.CheckUptimes(e.ctx, time.Now().Add(-48*time.Hour))
	if err != nil {
		e.t.Fatal(err)
	}
	for _, r := range rows {
		if r.CheckID == id {
			return r.Uptime
		}
	}
	return -1
}

// --- site checks --------------------------------------------------------------------

func TestSuccessfulRunRecordsStatusCertAndDomain(t *testing.T) {
	e := newTEnv(t)
	id := e.addCheck("https://shop.example.com/health")
	if n := e.runDue(); n != 1 {
		t.Fatalf("ran %d", n)
	}
	c := e.check(id)
	if c.Status != "up" || *c.LastHttpStatus != 200 || !c.CertExpiresAt.Equal(certExpiry) ||
		*c.Domain != "example.com" || !c.DomainExpiresAt.Equal(domainExpiry) {
		t.Fatalf("%+v", c)
	}
	if e.uptime(id) != 100 {
		t.Fatalf("uptime %v", e.uptime(id))
	}
}

func TestClaimedChecksAreNotClaimedAgain(t *testing.T) {
	e := newTEnv(t)
	e.addCheck("https://shop.example.com/")
	first, _ := e.q.ClaimDueChecks(e.ctx, 10)
	second, _ := e.q.ClaimDueChecks(e.ctx, 10)
	if len(first) != 1 || len(second) != 0 {
		t.Fatalf("first %d, second %d: next_run_at must move forward when claimed", len(first), len(second))
	}
}

func TestNotDueChecksAreSkipped(t *testing.T) {
	e := newTEnv(t)
	e.addCheck("https://shop.example.com/")
	e.exec("UPDATE checks SET next_run_at = now() + interval '1 hour'")
	if n := e.runDue(); n != 0 {
		t.Fatalf("ran %d", n)
	}
}

func TestSiteIsDownOnlyAfterConsecutiveFailures(t *testing.T) {
	e := newTEnv(t)
	id := e.addCheck("https://shop.example.com/")
	e.runDue()

	e.fake.httpOK = false
	e.makeDue()
	e.runDue()
	if c := e.check(id); c.Status != "up" || c.ConsecutiveFailures != 1 {
		t.Fatalf("one failure is a blip, not an outage: %s %d", c.Status, c.ConsecutiveFailures)
	}
	e.makeDue()
	e.runDue()
	if c := e.check(id); c.Status != "down" || *c.LastError != "HTTP 502" {
		t.Fatalf("%s %v", c.Status, c.LastError)
	}

	e.fake.httpOK = true
	e.makeDue()
	e.runDue()
	if c := e.check(id); c.Status != "up" || c.ConsecutiveFailures != 0 || c.LastError != nil {
		t.Fatalf("%+v", c)
	}
	if e.uptime(id) != 50 {
		t.Fatalf("uptime %v", e.uptime(id))
	}
}

func TestCertAndDomainAreNotRecheckedEveryRun(t *testing.T) {
	e := newTEnv(t)
	e.addCheck("https://shop.example.com/")
	e.runDue()
	e.makeDue()
	e.runDue()
	if e.fake.certCalls != 1 || strings.Join(e.fake.domainCalls, ",") != "example.com" {
		t.Fatalf("cert %d, domain %v", e.fake.certCalls, e.fake.domainCalls)
	}
}

func TestProbeErrorsAreRecordedAndKeepTheLastKnownDate(t *testing.T) {
	e := newTEnv(t)
	id := e.addCheck("https://shop.example.com/")
	e.runDue()

	e.fake.certErr = errors.New("certificate verify failed")
	e.fake.domainErr = errors.New("whois timeout")
	e.exec("UPDATE checks SET cert_checked_at = now() - interval '7 hours', domain_checked_at = now() - interval '25 hours'")
	e.makeDue()
	e.runDue()

	c := e.check(id)
	if c.Status != "up" || *c.CertError != "certificate verify failed" || *c.DomainError != "whois timeout" {
		t.Fatalf("%+v", c)
	}
	if c.CertExpiresAt == nil || !c.CertExpiresAt.Equal(certExpiry) || c.DomainExpiresAt == nil {
		t.Fatal("a failed lookup must not erase the last known expiry")
	}
}

func TestPlainHTTPCheckSkipsCert(t *testing.T) {
	e := newTEnv(t)
	id := e.addCheck("http://legacy.example.org/")
	e.runDue()
	if e.fake.certCalls != 0 || e.check(id).CertExpiresAt != nil {
		t.Fatal("cert probed for plain http")
	}
}

func TestCheckDeletedWhileProbingIsIgnored(t *testing.T) {
	e := newTEnv(t)
	id := e.addCheck("https://shop.example.com/")
	e.exec("DELETE FROM checks")
	if err := RunCheck(e.ctx, e.pool, e.fake.probes(), 2, id, time.Now()); err != nil {
		t.Fatal(err)
	}
}

func TestEnqueueDueChecksQueuesOneJobPerCheck(t *testing.T) {
	e := newTEnv(t)
	e.addCheck("https://a.example.com/")
	e.addCheck("https://b.example.com/")
	client, err := NewClient(Deps{Pool: e.pool, Config: testConfig(), Probes: e.fake.probes(), Log: quiet})
	if err != nil {
		t.Fatal(err)
	}
	n, err := EnqueueDueChecks(e.ctx, e.pool, client)
	if err != nil || n != 2 {
		t.Fatalf("queued %d, %v", n, err)
	}
	if n, _ := EnqueueDueChecks(e.ctx, e.pool, client); n != 0 {
		t.Fatalf("queued %d again", n)
	}
	var jobs int
	if err := e.pool.QueryRow(e.ctx, "SELECT count(*) FROM river_job WHERE kind = 'check_site' AND queue = $1", QueueChecks).Scan(&jobs); err != nil {
		t.Fatal(err)
	}
	if jobs != 2 {
		t.Fatalf("%d check_site jobs", jobs)
	}
}

// --- alerts -------------------------------------------------------------------------

func (e *tenv) evaluate(now time.Time) alerts.Counts {
	e.t.Helper()
	c, err := alerts.Evaluate(e.ctx, e.pool, Thresholds(testConfig()), now, false)
	if err != nil {
		e.t.Fatal(err)
	}
	return c
}

func (e *tenv) events() []string {
	e.t.Helper()
	rows, err := e.pool.Query(e.ctx, "SELECT event FROM notifications ORDER BY id")
	if err != nil {
		e.t.Fatal(err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var s string
		_ = rows.Scan(&s)
		out = append(out, s)
	}
	return out
}

func (e *tenv) addAgent(hostname string, lastSeen *time.Time) uuid.UUID {
	e.t.Helper()
	id, err := e.q.CreateAgent(e.ctx, db.CreateAgentParams{Hostname: hostname, TokenHash: strings.Repeat("0", 63) + hostname[:1]})
	if err != nil {
		e.t.Fatal(err)
	}
	if lastSeen != nil {
		e.exec("UPDATE agents SET last_seen_at = $2 WHERE id = $1", id, *lastSeen)
	}
	return id
}

func TestOfflineAgentOpensOneAlertAndResolves(t *testing.T) {
	e := newTEnv(t)
	now := time.Now().UTC()
	id := e.addAgent("web-1", &now)
	if c := e.evaluate(now); c != (alerts.Counts{}) {
		t.Fatalf("%+v", c)
	}
	e.exec("UPDATE agents SET last_seen_at = $2 WHERE id = $1", id, now.Add(-10*time.Minute))
	if c := e.evaluate(now); c.Opened != 1 {
		t.Fatalf("%+v", c)
	}
	if c := e.evaluate(now); c != (alerts.Counts{}) {
		t.Fatalf("evaluation must be idempotent: %+v", c)
	}
	open, _ := e.q.ListAlerts(e.ctx, true)
	if len(open) != 1 || open[0].Kind != "agent_offline" || open[0].Subject != "web-1" {
		t.Fatalf("%+v", open)
	}
	e.exec("UPDATE agents SET last_seen_at = $2 WHERE id = $1", id, now)
	if c := e.evaluate(now); c.Resolved != 1 {
		t.Fatalf("%+v", c)
	}
	if got := strings.Join(e.events(), ","); got != "opened,resolved" {
		t.Fatalf("events %s", got)
	}
	if open, _ := e.q.ListAlerts(e.ctx, true); len(open) != 0 {
		t.Fatal("alert still open")
	}
}

func TestNeverSeenAgentDoesNotAlert(t *testing.T) {
	e := newTEnv(t)
	e.addAgent("web-1", nil)
	if c := e.evaluate(time.Now()); c.Opened != 0 {
		t.Fatalf("%+v", c)
	}
}

func TestCertExpiryWarnsThenEscalates(t *testing.T) {
	e := newTEnv(t)
	now := time.Now().UTC()
	id := e.addCheck("https://shop.example.com/")
	e.exec("UPDATE checks SET status = 'up', cert_expires_at = $2 WHERE id = $1", id, now.Add(10*24*time.Hour+time.Hour))
	if c := e.evaluate(now); c.Opened != 1 {
		t.Fatalf("%+v", c)
	}
	e.exec("UPDATE checks SET cert_expires_at = $2 WHERE id = $1", id, now.Add(2*24*time.Hour+time.Minute))
	if c := e.evaluate(now); c.Escalated != 1 {
		t.Fatalf("%+v", c)
	}
	open, _ := e.q.ListAlerts(e.ctx, true)
	var d map[string]any
	_ = json.Unmarshal(open[0].Details, &d)
	if open[0].Severity != "critical" || d["days_left"] != float64(2) {
		t.Fatalf("%s %v", open[0].Severity, d)
	}
	// The severity never drops while the alert is open.
	e.exec("UPDATE checks SET cert_expires_at = $2 WHERE id = $1", id, now.Add(10*24*time.Hour))
	e.evaluate(now)
	if open, _ := e.q.ListAlerts(e.ctx, true); open[0].Severity != "critical" {
		t.Fatal("severity lowered")
	}
	if got := strings.Join(e.events(), ","); got != "opened,escalated" {
		t.Fatalf("events %s", got)
	}
}

func TestSiteDownAndDomainExpiring(t *testing.T) {
	e := newTEnv(t)
	now := time.Now().UTC()
	id := e.addCheck("https://shop.example.com/")
	e.exec("UPDATE checks SET status = 'down', last_error = 'HTTP 502', domain = 'example.com', domain_expires_at = $2 WHERE id = $1",
		id, now.Add(20*24*time.Hour))
	e.evaluate(now)
	open, _ := e.q.ListAlerts(e.ctx, true)
	kinds := map[string]db.Alert{}
	for _, a := range open {
		kinds[a.Kind] = a
	}
	if len(kinds) != 2 || kinds["domain_expiring"].Severity != "warning" || kinds["domain_expiring"].Subject != "example.com" ||
		kinds["site_down"].Severity != "critical" {
		t.Fatalf("%+v", kinds)
	}
}

func TestFarExpiryDoesNotAlert(t *testing.T) {
	e := newTEnv(t)
	now := time.Now().UTC()
	id := e.addCheck("https://shop.example.com/")
	e.exec("UPDATE checks SET cert_expires_at = $2, domain_expires_at = $3 WHERE id = $1",
		id, now.Add(60*24*time.Hour), now.Add(300*24*time.Hour))
	if c := e.evaluate(now); c.Opened != 0 {
		t.Fatalf("%+v", c)
	}
}

func TestConcurrentEvaluationsOpenOneAlert(t *testing.T) {
	e := newTEnv(t)
	id := e.addCheck("https://shop.example.com/")
	e.exec("UPDATE checks SET status = 'down' WHERE id = $1", id)
	var wg sync.WaitGroup
	errs := make(chan error, 4)
	for range 4 {
		wg.Go(func() {
			_, err := alerts.Evaluate(e.ctx, e.pool, Thresholds(testConfig()), time.Now(), false)
			errs <- err
		})
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	if got := len(e.events()); got != 1 {
		t.Fatalf("%d notifications for one problem", got)
	}
}

// --- delivery -------------------------------------------------------------------------

func (e *tenv) onePending() {
	id := e.addCheck("https://shop.example.com/")
	e.exec("UPDATE checks SET status = 'down', last_error = 'timeout after 10s' WHERE id = $1", id)
	e.evaluate(time.Now().UTC())
}

func TestWithoutTelegramNotificationsAreSkipped(t *testing.T) {
	e := newTEnv(t)
	e.onePending()
	c, err := alerts.Deliver(e.ctx, e.pool, nil, "ru", time.Now(), 20, quiet)
	if err != nil || c != (alerts.DeliveryCounts{Skipped: 1}) {
		t.Fatalf("%+v %v", c, err)
	}
	var skipped bool
	var sent *time.Time
	_ = e.pool.QueryRow(e.ctx, "SELECT skipped, sent_at FROM notifications").Scan(&skipped, &sent)
	if !skipped || sent == nil {
		t.Fatal("not marked as skipped")
	}
}

func TestTelegramDelivery(t *testing.T) {
	e := newTEnv(t)
	e.onePending()
	var got []map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/bot"+botToken+"/sendMessage" {
			t.Errorf("path %s", r.URL.Path)
		}
		var m map[string]any
		_ = json.NewDecoder(r.Body).Decode(&m)
		got = append(got, m)
		_, _ = w.Write([]byte(`{"ok": true}`))
	}))
	defer srv.Close()
	tg := alerts.Telegram{Client: srv.Client(), Token: botToken, ChatID: "-100123", BaseURL: srv.URL}

	for i, want := range []int{1, 0} {
		c, err := alerts.Deliver(e.ctx, e.pool, tg, "ru", time.Now(), 20, quiet)
		if err != nil || c.Sent != want {
			t.Fatalf("run %d: %+v %v", i, c, err)
		}
	}
	if len(got) != 1 || got[0]["chat_id"] != "-100123" || got[0]["parse_mode"] != "HTML" ||
		!strings.Contains(got[0]["text"].(string), "Сайт недоступен") || !strings.Contains(got[0]["text"].(string), "timeout after 10s") {
		t.Fatalf("%v", got)
	}
}

func TestTelegramFailureIsRetriedWithBackoffAndRedacted(t *testing.T) {
	e := newTEnv(t)
	e.onePending()
	srv := httptest.NewServer(http.NotFoundHandler())
	base := srv.URL
	srv.Close() // connection refused; the error names the URL, which holds the token
	tg := alerts.Telegram{Client: &http.Client{}, Token: botToken, ChatID: "-100123", BaseURL: base}

	now := time.Now().UTC().Truncate(time.Microsecond)
	c, err := alerts.Deliver(e.ctx, e.pool, tg, "en", now, 20, quiet)
	if err != nil || c.Failed != 1 {
		t.Fatalf("%+v %v", c, err)
	}
	var attempts int
	var next time.Time
	var lastErr string
	var sent *time.Time
	if err := e.pool.QueryRow(e.ctx, "SELECT attempts, next_attempt_at, last_error, sent_at FROM notifications").Scan(&attempts, &next, &lastErr, &sent); err != nil {
		t.Fatal(err)
	}
	if attempts != 1 || sent != nil || !next.Equal(now.Add(30*time.Second)) {
		t.Fatalf("attempts %d next %v sent %v", attempts, next, sent)
	}
	if lastErr == "" || strings.Contains(lastErr, botToken) || strings.Contains(lastErr, "telegram-bot-token") {
		t.Fatalf("the bot token must never be stored: %q", lastErr)
	}
	if c, _ := alerts.Deliver(e.ctx, e.pool, tg, "en", now.Add(5*time.Second), 20, quiet); c != (alerts.DeliveryCounts{}) {
		t.Fatalf("not due yet, but %+v", c)
	}
}

// --- retention ------------------------------------------------------------------------

func TestRetentionDeletesOnlyOldRows(t *testing.T) {
	e := newTEnv(t)
	now := time.Now().UTC()
	agent := e.addAgent("web-1", &now)
	for _, days := range []int{1, 6, 8, 30} {
		e.exec(`INSERT INTO heartbeats (agent_id, received_at, uptime_seconds, load1, cpu_count, mem_total_bytes,
			mem_available_bytes, disk_total_bytes, disk_free_bytes) VALUES ($1, $2, 1, 0, 1, 1, 1, 1, 1)`,
			agent, now.AddDate(0, 0, -days))
	}
	check := e.addCheck("https://shop.example.com/")
	for _, days := range []int{29, 31} {
		e.exec("INSERT INTO check_results (check_id, checked_at, ok) VALUES ($1, $2, true)", check, now.AddDate(0, 0, -days))
	}
	deleted, err := RunRetention(e.ctx, e.pool, testConfig(), now)
	if err != nil || deleted["heartbeats"] != 2 || deleted["check_results"] != 1 {
		t.Fatalf("%v %v", deleted, err)
	}
	var left int
	_ = e.pool.QueryRow(e.ctx, "SELECT count(*) FROM heartbeats").Scan(&left)
	if left != 2 {
		t.Fatalf("%d heartbeats left", left)
	}
}

func TestRetentionDeletesOnlyOldRollups(t *testing.T) {
	e := newTEnv(t)
	now := time.Now().UTC().Truncate(time.Hour)
	agent := e.addAgent("web-1", &now)
	insert := func(table string, days int) {
		// table is one of two constants below, never user input.
		e.exec(`INSERT INTO `+table+` (agent_id, bucket, sample_count, load1_avg, load1_max)
			VALUES ($1, $2, 1, 0, 0)`, agent, now.AddDate(0, 0, -days))
	}
	for _, days := range []int{89, 91} {
		insert("metrics_5m", days)
	}
	for _, days := range []int{729, 731, 800} {
		insert("metrics_1h", days)
	}
	deleted, err := RunRetention(e.ctx, e.pool, testConfig(), now)
	if err != nil || deleted["metrics_5m"] != 1 || deleted["metrics_1h"] != 2 {
		t.Fatalf("%v %v", deleted, err)
	}
	var left5m, left1h int
	_ = e.pool.QueryRow(e.ctx, "SELECT count(*) FROM metrics_5m").Scan(&left5m)
	_ = e.pool.QueryRow(e.ctx, "SELECT count(*) FROM metrics_1h").Scan(&left1h)
	if left5m != 1 || left1h != 1 {
		t.Fatalf("left: metrics_5m %d, metrics_1h %d", left5m, left1h)
	}
}

func TestRetentionDeletesOnlyOldInventoryEvents(t *testing.T) {
	e := newTEnv(t)
	now := time.Now().UTC()
	agent := e.addAgent("web-1", &now)
	for _, days := range []int{364, 366} {
		e.exec(`INSERT INTO inventory_events (agent_id, occurred_at, action, name, arch, new_version)
			VALUES ($1, $2, 'added', 'curl', 'amd64', '8.0')`, agent, now.AddDate(0, 0, -days))
	}
	deleted, err := RunRetention(e.ctx, e.pool, testConfig(), now)
	if err != nil || deleted["inventory_events"] != 1 {
		t.Fatalf("%v %v", deleted, err)
	}
	var left int
	_ = e.pool.QueryRow(e.ctx, "SELECT count(*) FROM inventory_events").Scan(&left)
	if left != 1 {
		t.Fatalf("%d inventory events left", left)
	}
}

func TestRetentionForgetsOnlyPortsClosedLongAgo(t *testing.T) {
	e := newTEnv(t)
	now := time.Now().UTC()
	agent := e.addAgent("web-1", &now)
	old, recent := now.AddDate(0, 0, -ClosedPortDays-1), now.AddDate(0, 0, -ClosedPortDays+1)
	for port, closed := range map[int]*time.Time{1: nil, 2: &old, 3: &recent} {
		e.exec(`INSERT INTO listening_ports (agent_id, protocol, address, port, first_seen_at, opened_at, closed_at)
			VALUES ($1, 'tcp', '0.0.0.0', $2, $3, $3, $4)`, agent, port, old, closed)
	}
	deleted, err := RunRetention(e.ctx, e.pool, testConfig(), now)
	if err != nil || deleted["listening_ports"] != 1 {
		t.Fatalf("%v %v", deleted, err)
	}
	var left int
	_ = e.pool.QueryRow(e.ctx, "SELECT count(*) FROM listening_ports WHERE port <> 2").Scan(&left)
	if left != 2 {
		t.Fatalf("%d ports left", left)
	}
}

// --- pending updates and reboots ------------------------------------------------------

func (e *tenv) pendingUpdate(agent uuid.UUID, name string, security bool, since time.Time) {
	e.t.Helper()
	e.exec(`INSERT INTO package_updates (agent_id, name, arch, current_version, candidate_version, origin, security, major, first_seen_at)
		VALUES ($1, $2, 'amd64', '1.0', '1.1', 'Debian-Security:12/stable-security', $3, false, $4)`, agent, name, security, since)
}

func (e *tenv) openAlerts(kind string) []db.Alert {
	e.t.Helper()
	all, err := e.q.ListOpenAlerts(e.ctx)
	if err != nil {
		e.t.Fatal(err)
	}
	var out []db.Alert
	for _, a := range all {
		if a.Kind == kind {
			out = append(out, a)
		}
	}
	return out
}

func TestSecurityUpdatesPendingTooLongAlert(t *testing.T) {
	e := newTEnv(t)
	now := time.Now().UTC()
	agent := e.addAgent("web-1", &now)
	e.pendingUpdate(agent, "libc6", true, now.AddDate(0, 0, -1))
	e.pendingUpdate(agent, "bash", false, now.AddDate(0, 0, -30))
	if e.evaluate(now); len(e.openAlerts(alerts.KindSecurityUpdate)) != 0 {
		t.Fatal("alert for a security update pending one day, or for a non-security one")
	}

	e.exec("UPDATE package_updates SET first_seen_at = $1 WHERE name = 'libc6'", now.AddDate(0, 0, -4))
	e.pendingUpdate(agent, "openssl", true, now.AddDate(0, 0, -5))
	if c := e.evaluate(now); c.Opened != 1 {
		t.Fatalf("%+v", c)
	}
	open := e.openAlerts(alerts.KindSecurityUpdate)
	if len(open) != 1 || open[0].Subject != "web-1" || open[0].Severity != alerts.SeverityWarning {
		t.Fatalf("%+v", open)
	}
	var d map[string]any
	_ = json.Unmarshal(open[0].Details, &d)
	if d["count"] != float64(2) || d["packages"].([]any)[0] != "openssl" {
		t.Errorf("details: %v", d)
	}

	// Upgraded: the rows are gone, the alert resolves.
	e.exec("DELETE FROM package_updates")
	if c := e.evaluate(now); c.Resolved != 1 {
		t.Fatalf("%+v", c)
	}
}

func TestRebootPendingTooLongAlert(t *testing.T) {
	e := newTEnv(t)
	now := time.Now().UTC()
	agent := e.addAgent("web-1", &now)
	e.exec(`UPDATE agents SET reboot_required = true, reboot_required_since = $2,
		reboot_reasons = '["linux-image-6.1.0-21-amd64"]' WHERE id = $1`, agent, now.AddDate(0, 0, -2))
	if e.evaluate(now); len(e.openAlerts(alerts.KindRebootPending)) != 0 {
		t.Fatal("alert before DAEMON_REBOOT_WARN_DAYS passed")
	}
	e.exec("UPDATE agents SET reboot_required_since = $2 WHERE id = $1", agent, now.AddDate(0, 0, -8))
	if c := e.evaluate(now); c.Opened != 1 {
		t.Fatalf("%+v", c)
	}
	e.exec("UPDATE agents SET reboot_required = false, reboot_required_since = NULL WHERE id = $1", agent)
	if c := e.evaluate(now); c.Resolved != 1 {
		t.Fatalf("%+v", c)
	}
}

func (e *tenv) setDisk(agent uuid.UUID, total, free int64) {
	e.t.Helper()
	metrics, err := json.Marshal(map[string]any{"disk_total_bytes": total, "disk_free_bytes": free})
	if err != nil {
		e.t.Fatal(err)
	}
	e.exec("UPDATE agents SET last_metrics = $2 WHERE id = $1", agent, metrics)
}

func TestDiskUsageWarnsEscalatesAndResolves(t *testing.T) {
	e := newTEnv(t)
	now := time.Now().UTC()
	agent := e.addAgent("db-1", &now)

	// Unreadable (total = 0) and below threshold (< 80%) stay silent.
	e.setDisk(agent, 0, 0)
	if e.evaluate(now); len(e.openAlerts(alerts.KindDiskUsage)) != 0 {
		t.Fatal("alerted on zero disk total")
	}
	e.setDisk(agent, 1000, 201) // 79.9% -> floor 79
	if e.evaluate(now); len(e.openAlerts(alerts.KindDiskUsage)) != 0 {
		t.Fatal("alerted below 80%")
	}

	// 80% opens a warning.
	e.setDisk(agent, 1000, 200)
	if c := e.evaluate(now); c.Opened != 1 {
		t.Fatalf("opened %+v", c)
	}
	open := e.openAlerts(alerts.KindDiskUsage)
	if len(open) != 1 || open[0].Severity != alerts.SeverityWarning || open[0].Subject != "db-1" {
		t.Fatalf("%+v", open)
	}

	// Minor free-space jitter inside the same integer percent does not churn details.
	e.setDisk(agent, 1000, 195) // 80.5% -> still floor 80
	if c := e.evaluate(now); c != (alerts.Counts{}) {
		t.Fatalf("unexpected change %+v", c)
	}

	// 91% escalates to critical; dipping back to 85% keeps critical while open.
	e.setDisk(agent, 1000, 90)
	if c := e.evaluate(now); c.Escalated != 1 {
		t.Fatalf("escalated %+v", c)
	}
	e.setDisk(agent, 1000, 150)
	e.evaluate(now)
	if open := e.openAlerts(alerts.KindDiskUsage); len(open) != 1 || open[0].Severity != alerts.SeverityCritical {
		t.Fatalf("severity dropped: %+v", open)
	}

	// Reclaiming space below 80% resolves the alert.
	e.setDisk(agent, 1000, 300)
	if c := e.evaluate(now); c.Resolved != 1 {
		t.Fatalf("resolved %+v", c)
	}
	if got := strings.Join(e.events(), ","); got != "opened,escalated,resolved" {
		t.Fatalf("events %s", got)
	}
}

func TestDiskUsageHysteresisAcrossThreshold(t *testing.T) {
	e := newTEnv(t)
	now := time.Now().UTC()
	agent := e.addAgent("db-1", &now)

	e.setDisk(agent, 1000, 200) // 80% opens
	if c := e.evaluate(now); c.Opened != 1 {
		t.Fatalf("opened %+v", c)
	}
	// Hovering around the threshold neither closes nor reopens the alert.
	for _, free := range []int64{210, 190, 205, 250, 210, 195} { // 79%, 81%, 79.5%, 75%, 79%, 80.5%
		e.setDisk(agent, 1000, free)
		if c := e.evaluate(now); c.Resolved != 0 || c.Opened != 0 {
			t.Fatalf("free=%d churned: %+v", free, c)
		}
	}
	// Only clearly below the warning threshold (< 75%) resolves it.
	e.setDisk(agent, 1000, 251) // 74.9% -> floor 74
	if c := e.evaluate(now); c.Resolved != 1 {
		t.Fatalf("resolved %+v", c)
	}
	// Once closed, 79% does not reopen: opening still needs the full threshold.
	e.setDisk(agent, 1000, 210)
	if c := e.evaluate(now); c != (alerts.Counts{}) {
		t.Fatalf("reopened below threshold: %+v", c)
	}
	if got := strings.Join(e.events(), ","); got != "opened,resolved" {
		t.Fatalf("events %s", got)
	}
}

func TestDiskUsageIgnoresSilentHosts(t *testing.T) {
	e := newTEnv(t)
	now := time.Now().UTC()
	silent := now.Add(-time.Hour)

	// A silent host with old full-disk numbers opens nothing.
	stale := e.addAgent("old-1", &silent)
	e.setDisk(stale, 1000, 10)
	if e.evaluate(now); len(e.openAlerts(alerts.KindDiskUsage)) != 0 {
		t.Fatal("alerted on the numbers of a silent host")
	}

	// An alert open when the host goes silent stays, without a false "resolved".
	live := e.addAgent("db-1", &now)
	e.setDisk(live, 1000, 100)
	e.evaluate(now)
	e.exec("UPDATE agents SET last_seen_at = $2 WHERE id = $1", live, silent)
	e.evaluate(now) // opens the host's offline alert
	if open := e.openAlerts(alerts.KindDiskUsage); len(open) != 1 {
		t.Fatalf("%+v", open)
	}
	// Fresh numbers decide again.
	e.exec("UPDATE agents SET last_seen_at = $2 WHERE id = $1", live, now)
	e.setDisk(live, 1000, 500)
	e.evaluate(now) // also closes the host's offline alert
	if open := e.openAlerts(alerts.KindDiskUsage); len(open) != 0 {
		t.Fatalf("disk alert still open: %+v", open)
	}
}
