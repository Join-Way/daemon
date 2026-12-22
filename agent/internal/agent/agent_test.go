package agent

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/join-way/daemon/agent/internal/collect"
	"github.com/join-way/daemon/agent/internal/keys"
	"github.com/join-way/daemon/agent/internal/state"
	"github.com/join-way/daemon/protocol"
)

const dpkgSample = "bash\t5.2.21-2ubuntu4\tamd64\tii \nopenssl\t3.0.13\tamd64\tii \n"

// fakeServer imitates daemon-server API v1 and records what it receives.
type fakeServer struct {
	t          *testing.T
	mu         sync.Mutex
	heartbeats []protocol.HeartbeatRequest
	rejectAll  atomic.Bool
	failNext   atomic.Bool // answer one heartbeat with a 500
	srv        *httptest.Server
}

func newFakeServer(t *testing.T) *fakeServer {
	f := &fakeServer{t: t}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/v1/agents/register", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			EnrollToken string `json:"enroll_token"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		if body.EnrollToken != "enroll-token-0123456789" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.WriteHeader(http.StatusCreated)
		// A hostile server tries to slip in its own operator key. The agent must ignore it.
		_, _ = io.WriteString(w, `{"agent_id": "agent-1", "agent_token": "dmn_agt_secret",
			"operator_keys": [{"id": "ed25519:evil", "pubkey": "`+strings.Repeat("A", 43)+`="}]}`)
	})
	mux.HandleFunc("POST /api/v1/agents/heartbeat", func(w http.ResponseWriter, r *http.Request) {
		if f.rejectAll.Load() || r.Header.Get("Authorization") != "Bearer dmn_agt_secret" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		var hb protocol.HeartbeatRequest
		if err := json.NewDecoder(r.Body).Decode(&hb); err != nil {
			t.Error(err)
		}
		if f.failNext.CompareAndSwap(true, false) {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		f.mu.Lock()
		f.heartbeats = append(f.heartbeats, hb)
		f.mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("GET /api/v1/agents/tasks", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, `{"tasks": [{"task_id": "t1", "kind": "apt.upgrade_package"}]}`)
	})
	f.srv = httptest.NewServer(mux)
	t.Cleanup(f.srv.Close)
	return f
}

// got returns a copy of the heartbeats received so far.
func (f *fakeServer) got() []protocol.HeartbeatRequest {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]protocol.HeartbeatRequest(nil), f.heartbeats...)
}

func testConfig(t *testing.T, server string) Config {
	dir := t.TempDir()
	return Config{
		Server:            server,
		EnrollToken:       "enroll-token-0123456789",
		StatePath:         filepath.Join(dir, "state.json"),
		KeysPath:          filepath.Join(dir, "operator-keys.json"),
		Disk:              "/",
		Interval:          10 * time.Millisecond,
		InventoryInterval: time.Hour,
		Once:              true,
		Version:           "test",
		Logger:            slog.New(slog.NewTextHandler(io.Discard, nil)),
		Collector: &collect.Collector{
			Root: dir,
			Run: func(context.Context, string, ...string) ([]byte, error) {
				return []byte(dpkgSample), nil
			},
			LookPath: func(name string) bool { return name == "dpkg-query" },
			Hostname: func() (string, error) { return "web-1", nil },
			StatFS:   func(string) (uint64, uint64, error) { return 100, 40, nil },
		},
	}
}

func TestOnceEnrollsAndSendsInventory(t *testing.T) {
	f := newFakeServer(t)
	cfg := testConfig(t, f.srv.URL)

	if err := Run(context.Background(), cfg); err != nil {
		t.Fatal(err)
	}

	st, err := state.Load(cfg.StatePath)
	if err != nil {
		t.Fatal(err)
	}
	if st.AgentID != "agent-1" || st.AgentToken != "dmn_agt_secret" || st.Server != f.srv.URL {
		t.Errorf("state = %+v", st)
	}
	got := f.got()
	if len(got) != 1 {
		t.Fatalf("heartbeats = %d", len(got))
	}
	hb := got[0]
	if hb.Host.Hostname != "web-1" || hb.Packages == nil || len(*hb.Packages) != 2 || hb.Metrics.DiskTotalBytes != 100 {
		t.Errorf("heartbeat = %+v", hb)
	}
	if hb.Capabilities == nil || (*hb.Capabilities)["packages"] != "dpkg" || (*hb.Capabilities)["port_owners"] != false {
		t.Errorf("capabilities = %v", hb.Capabilities)
	}
}

// The enroll path must never write operator keys, whatever the server sends.
func TestEnrollNeverWritesOperatorKeys(t *testing.T) {
	f := newFakeServer(t)
	cfg := testConfig(t, f.srv.URL)
	if err := Run(context.Background(), cfg); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(cfg.KeysPath); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("keys file exists after enrollment (err=%v)", err)
	}
	b, _ := os.ReadFile(cfg.StatePath)
	if strings.Contains(string(b), "operator") || strings.Contains(string(b), "evil") {
		t.Errorf("state file picked up server-provided keys:\n%s", b)
	}
}

func TestSecondRunReusesIdentity(t *testing.T) {
	f := newFakeServer(t)
	cfg := testConfig(t, f.srv.URL)
	if err := Run(context.Background(), cfg); err != nil {
		t.Fatal(err)
	}
	cfg.EnrollToken = ""
	cfg.Server = ""
	if err := Run(context.Background(), cfg); err != nil {
		t.Fatalf("second run without enroll token: %v", err)
	}
	if n := len(f.got()); n != 2 {
		t.Errorf("heartbeats = %d", n)
	}
}

func TestUnauthorizedHeartbeatStopsForReenroll(t *testing.T) {
	f := newFakeServer(t)
	cfg := testConfig(t, f.srv.URL)
	if err := Run(context.Background(), cfg); err != nil {
		t.Fatal(err)
	}
	f.rejectAll.Store(true)
	cfg.Once = false

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	err := Run(ctx, cfg)
	if !errors.Is(err, ErrReenroll) {
		t.Fatalf("err = %v, want ErrReenroll", err)
	}
	if _, err := state.Load(cfg.StatePath); err != nil {
		t.Errorf("state must be kept for the operator to inspect: %v", err)
	}
}

func TestWrongEnrollToken(t *testing.T) {
	f := newFakeServer(t)
	cfg := testConfig(t, f.srv.URL)
	cfg.EnrollToken = "wrong-token-0123456789"
	err := Run(context.Background(), cfg)
	if err == nil || !strings.Contains(err.Error(), "enrollment rejected") {
		t.Fatalf("err = %v", err)
	}
	if _, err := os.Stat(cfg.StatePath); !errors.Is(err, os.ErrNotExist) {
		t.Error("state written after a failed enrollment")
	}
}

func TestNotEnrolledWithoutToken(t *testing.T) {
	cfg := testConfig(t, "https://daemon.example")
	cfg.EnrollToken = ""
	err := Run(context.Background(), cfg)
	if err == nil || !strings.Contains(err.Error(), "-enroll-token") {
		t.Fatalf("err = %v", err)
	}
}

func TestServerMismatchIsAnError(t *testing.T) {
	f := newFakeServer(t)
	cfg := testConfig(t, f.srv.URL)
	if err := Run(context.Background(), cfg); err != nil {
		t.Fatal(err)
	}
	cfg.Server = "https://other.example"
	err := Run(context.Background(), cfg)
	if err == nil || !strings.Contains(err.Error(), "enrolled with") {
		t.Fatalf("err = %v", err)
	}
}

func TestPlainHTTPToRemoteServerIsRefused(t *testing.T) {
	cfg := testConfig(t, "http://daemon.example")
	err := Run(context.Background(), cfg)
	if err == nil || !strings.Contains(err.Error(), "https") {
		t.Fatalf("err = %v", err)
	}
}

func TestLoopRunsUntilCancelled(t *testing.T) {
	f := newFakeServer(t)
	cfg := testConfig(t, f.srv.URL)
	cfg.Once = false
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- Run(ctx, cfg) }()

	deadline := time.After(5 * time.Second)
	for {
		n := len(f.got())
		if n >= 3 {
			break
		}
		select {
		case <-deadline:
			t.Fatalf("only %d heartbeats", n)
		case <-time.After(5 * time.Millisecond):
		}
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	got := f.got()
	if got[0].Packages == nil || got[1].Packages != nil {
		t.Error("inventory must be sent on the first heartbeat only, until it is due again")
	}
}

func TestAuthorizeDefaultsToDeny(t *testing.T) {
	pub, _, _ := keys.Generate(nil)
	pinned := []keys.Key{{ID: keys.Fingerprint(pub), PubKey: keys.EncodePublicKey(pub)}}
	str := func(s string) *string { return &s }
	signed := protocol.Task{TaskId: "t", Kind: "backup.run", EnvelopeB64: str("e"), KeyId: str(pinned[0].ID), SigB64: str("s")}

	cases := []struct {
		name   string
		task   protocol.Task
		pinned []keys.Key
		want   error
	}{
		{"unsigned mutating", protocol.Task{TaskId: "t", Kind: "backup.run"}, pinned, ErrUnsignedMutating},
		{"unsigned unknown kind", protocol.Task{TaskId: "t", Kind: "shell"}, pinned, ErrUnsignedMutating},
		{"signed, no keys pinned", signed, nil, ErrNoPinnedKeys},
		{"signed by unknown key", protocol.Task{TaskId: "t", Kind: "x", EnvelopeB64: str("e"), KeyId: str("ed25519:other"), SigB64: str("s")}, pinned, ErrUnknownKey},
		{"signed by pinned key", signed, pinned, ErrNotImplemented},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if err := Authorize(tc.task, tc.pinned); !errors.Is(err, tc.want) {
				t.Errorf("err = %v, want %v", err, tc.want)
			}
		})
	}
}

func TestInventoryCarriesPendingUpdates(t *testing.T) {
	f := newFakeServer(t)
	cfg := testConfig(t, f.srv.URL)
	cfg.Once = false
	cfg.Collector.LookPath = func(name string) bool { return name == "dpkg-query" || name == "apt-get" }
	cfg.Collector.Run = func(_ context.Context, name string, _ ...string) ([]byte, error) {
		if name == "apt-get" {
			return []byte("Inst libc6 [2.36-9] (2.36-9+deb12u15 Debian-Security:12/stable-security [amd64])\n"), nil
		}
		return []byte(dpkgSample), nil
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- Run(ctx, cfg) }()
	deadline := time.After(5 * time.Second)
	for len(f.got()) < 2 {
		select {
		case <-deadline:
			t.Fatal("no second heartbeat")
		case <-time.After(5 * time.Millisecond):
		}
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}

	got := f.got()
	u := got[0].Updates
	if u == nil || u.Manager != "apt" || u.Error != nil || len(u.Updates) != 1 || u.Updates[0].Name != "libc6" ||
		u.Updates[0].Security == nil || !*u.Updates[0].Security {
		t.Fatalf("first heartbeat updates = %+v", u)
	}
	if got[1].Updates != nil {
		t.Error("updates must travel with the inventory only")
	}
}

func TestPackageChangeSendsInventoryEarly(t *testing.T) {
	f := newFakeServer(t)
	cfg := testConfig(t, f.srv.URL)
	cfg.Once = false
	status := filepath.Join(cfg.Collector.Root, "var", "lib", "dpkg", "status")
	if err := os.MkdirAll(filepath.Dir(status), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(status, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- Run(ctx, cfg) }()

	wait := func(n int) {
		deadline := time.After(5 * time.Second)
		for len(f.got()) < n {
			select {
			case <-deadline:
				t.Fatalf("only %d heartbeats", len(f.got()))
			case <-time.After(5 * time.Millisecond):
			}
		}
	}
	wait(3)
	// "apt upgrade" ran: the dpkg database changed.
	later := time.Now().Add(time.Minute)
	if err := os.Chtimes(status, later, later); err != nil {
		t.Fatal(err)
	}
	before := len(f.got())
	wait(before + 3)
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}

	withInventory := 0
	for _, hb := range f.got() {
		if hb.Packages != nil {
			withInventory++
		}
	}
	if withInventory != 2 {
		t.Fatalf("%d heartbeats carried the inventory, want 2 (start and after the change)", withInventory)
	}
}
