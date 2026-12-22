package agent

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/join-way/daemon/agent/internal/client"
)

// The warning is one line per change, so tests count it by this text.
const olderWarning = "the server is older than this agent"

// Fields a v0.3.0 server does not know; it answers 422 to any of them.
var newFields = []string{`"os_id"`, `"os_version_id"`, `"source_name"`, `"source_version"`, `"listening_ports":{`}

// olderServer puts a check in front of the fake server: while on, a request
// with a field v0.3.0 does not know is refused.
type olderServer struct {
	*fakeServer
	url     string
	old     bool
	refused int  // requests answered with 422
	always  bool // refuse every heartbeat, whatever it carries
}

func newOlderServer(t *testing.T) *olderServer {
	s := &olderServer{fakeServer: newFakeServer(t), old: true}
	next := s.srv.Config.Handler
	front := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Error(err)
		}
		refuse := s.always && strings.HasSuffix(r.URL.Path, "/heartbeat")
		for _, f := range newFields {
			refuse = refuse || s.old && strings.Contains(string(body), f)
		}
		if refuse && !s.rejectAll.Load() {
			s.refused++
			w.WriteHeader(http.StatusUnprocessableEntity)
			_, _ = io.WriteString(w, `{"detail": "body: property is unsupported"}`)
			return
		}
		r.Body = io.NopCloser(bytes.NewReader(body))
		next.ServeHTTP(w, r)
	}))
	t.Cleanup(front.Close)
	s.url = front.URL
	return s
}

// newerHost gives the collector what a v0.3.0 server has no fields for: an
// os-release with an ID, and a listening port.
func newerHost(t *testing.T, cfg Config) {
	t.Helper()
	files := map[string]string{
		"etc/os-release": "ID=debian\nVERSION_ID=\"12\"\nPRETTY_NAME=\"Debian GNU/Linux 12\"\n",
		"proc/net/tcp":   "  sl  local_address rem_address   st\n   0: 00000000:0016 00000000:0000 0A x\n",
		"proc/net/udp":   "  sl  local_address rem_address   st\n",
	}
	for name, content := range files {
		path := filepath.Join(cfg.Collector.Root, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

func TestOnceWithAnOlderServerSendsABasicHeartbeat(t *testing.T) {
	s := newOlderServer(t)
	cfg := testConfig(t, s.url)
	newerHost(t, cfg)
	var logs bytes.Buffer
	cfg.Logger = slog.New(slog.NewTextHandler(&logs, nil))

	if err := Run(context.Background(), cfg); err != nil {
		t.Fatal(err)
	}

	got := s.got()
	if len(got) != 1 {
		t.Fatalf("heartbeats = %d", len(got))
	}
	hb := got[0]
	if hb.Host.Hostname != "web-1" || hb.Host.OsId != nil || hb.ListeningPorts != nil ||
		hb.Packages == nil || len(*hb.Packages) != 2 || hb.Metrics.DiskTotalBytes != 100 {
		t.Errorf("heartbeat = %+v", hb)
	}
	if hb.Capabilities == nil || (*hb.Capabilities)["packages"] != "dpkg" || (*hb.Capabilities)["listening_ports"] != nil {
		t.Errorf("capabilities = %v", hb.Capabilities)
	}
	if n := strings.Count(logs.String(), olderWarning); n != 1 {
		t.Errorf("%d warnings, want 1:\n%s", n, logs.String())
	}
	if !strings.Contains(logs.String(), "basic heartbeat sent") {
		t.Errorf("-once does not say it was a basic heartbeat:\n%s", logs.String())
	}
}

// From the first refusal on: basic for an hour, then the full form again, and
// everything at once when the server has been upgraded.
func TestBasicHeartbeatsUntilTheServerIsUpgraded(t *testing.T) {
	s := newOlderServer(t)
	cfg := testConfig(t, s.url)
	newerHost(t, cfg)
	var logs bytes.Buffer
	cfg.Logger = slog.New(slog.NewTextHandler(&logs, nil))
	r := &runner{cfg: cfg, log: cfg.Logger}
	if err := r.ensureEnrolled(context.Background()); err != nil {
		t.Fatal(err)
	}
	s.refused = 0

	// beat sends one heartbeat and reports how many requests were refused on
	// the way, and what the accepted one carried.
	beat := func() (refused int, full, inventory bool) {
		t.Helper()
		before := s.refused
		if err := r.tick(context.Background()); err != nil {
			t.Fatal(err)
		}
		got := s.got()
		hb := got[len(got)-1]
		return s.refused - before, hb.ListeningPorts != nil && hb.Host.OsId != nil, hb.Packages != nil
	}
	expect := func(what string, wantRefused int, wantFull, wantInventory bool) {
		t.Helper()
		refused, full, inventory := beat()
		if refused != wantRefused || full != wantFull || inventory != wantInventory {
			t.Errorf("%s: refused %d, full %v, inventory %v; want %d, %v, %v",
				what, refused, full, inventory, wantRefused, wantFull, wantInventory)
		}
	}
	anHourPasses := func() { r.basicUntil = r.basicUntil.Add(-basicRetry) }

	expect("first heartbeat", 1, false, true)
	if left := time.Until(r.basicUntil); left < basicRetry-time.Minute || left > basicRetry {
		t.Errorf("basic for %v, want %v", left, basicRetry)
	}
	expect("within the hour", 0, false, false)
	anHourPasses()
	expect("tried again, still old", 1, false, true)
	expect("within the next hour", 0, false, false)

	s.old = false
	expect("upgraded, within the hour", 0, false, false)
	anHourPasses()
	expect("after the hour", 0, true, true)
	expect("the next one", 0, false, false) // nothing changed, so no ports
	if !r.basicUntil.IsZero() {
		t.Error("still basic")
	}
	if n := strings.Count(logs.String(), olderWarning); n != 1 {
		t.Errorf("%d warnings, want 1:\n%s", n, logs.String())
	}

	// A server that is rolled back is warned about again.
	s.old = true
	r.lastInventory = time.Time{}
	expect("downgraded", 1, false, true)
	if n := strings.Count(logs.String(), olderWarning); n != 2 {
		t.Errorf("%d warnings, want 2", n)
	}

	// 401 is what it was.
	s.rejectAll.Store(true)
	if err := r.tick(context.Background()); !errors.Is(err, ErrReenroll) {
		t.Errorf("401 on a basic heartbeat: %v", err)
	}
}

// A 422 for the basic form too is not about the server's age.
func TestRefusedBasicHeartbeatIsAnError(t *testing.T) {
	s := newOlderServer(t)
	s.always = true
	cfg := testConfig(t, s.url)
	var logs bytes.Buffer
	cfg.Logger = slog.New(slog.NewTextHandler(&logs, nil))

	err := Run(context.Background(), cfg)
	if !errors.Is(err, client.ErrRejected) {
		t.Fatalf("err = %v", err)
	}
	if s.refused != 2 || strings.Contains(logs.String(), olderWarning) {
		t.Errorf("refused %d, logs:\n%s", s.refused, logs.String())
	}
}
