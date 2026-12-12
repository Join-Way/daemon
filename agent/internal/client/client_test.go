package client

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/join-way/daemon/protocol"
)

func TestValidateServerURL(t *testing.T) {
	ok := []string{
		"https://daemon.example.com",
		"https://daemon.example.com/",
		"https://daemon.example.com:8443/prefix",
		"http://127.0.0.1:8000",
		"http://localhost:8000",
		"http://[::1]:8000",
	}
	for _, s := range ok {
		if _, err := ValidateServerURL(s, false); err != nil {
			t.Errorf("%s: %v", s, err)
		}
	}
	bad := []string{
		"http://daemon.example.com",
		"ftp://daemon.example.com",
		"daemon.example.com",
		"https://user:pass@daemon.example.com",
		"https://daemon.example.com/?x=1",
		"",
	}
	for _, s := range bad {
		if _, err := ValidateServerURL(s, false); err == nil {
			t.Errorf("%s: accepted", s)
		}
	}
	if _, err := ValidateServerURL("http://10.0.0.5:8000", true); err != nil {
		t.Errorf("allowHTTP: %v", err)
	}
	u, _ := ValidateServerURL("https://d.example/", false)
	if u.String() != "https://d.example" {
		t.Errorf("trailing slash kept: %s", u)
	}
}

func newTestClient(t *testing.T, h http.HandlerFunc) *Client {
	t.Helper()
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	return New(u, "test")
}

func TestRegister(t *testing.T) {
	c := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/api/v1/agents/register" {
			t.Errorf("%s %s", r.Method, r.URL.Path)
		}
		if r.Header.Get("Authorization") != "" {
			t.Error("register must not send a bearer token")
		}
		var body struct {
			EnrollToken string            `json:"enroll_token"`
			Host        protocol.HostInfo `json:"host"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Error(err)
		}
		if body.EnrollToken != "enroll" || body.Host.Hostname != "web-1" {
			t.Errorf("body = %+v", body)
		}
		w.WriteHeader(http.StatusCreated)
		_, _ = io.WriteString(w, `{"agent_id": "id-1", "agent_token": "dmn_agt_abc"}`)
	})
	got, err := c.Register(context.Background(), "enroll", protocol.HostInfo{Hostname: "web-1"})
	if err != nil {
		t.Fatal(err)
	}
	if got.AgentId != "id-1" || got.AgentToken != "dmn_agt_abc" {
		t.Errorf("got %+v", got)
	}
}

func TestUnauthorizedIsDistinguishable(t *testing.T) {
	c := newTestClient(t, func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
	})
	err := c.Heartbeat(context.Background(), "dmn_agt_x", protocol.HeartbeatRequest{})
	if !errors.Is(err, ErrUnauthorized) {
		t.Errorf("err = %v", err)
	}
}

func TestHeartbeatSendsBearerAndOmitsEmptyPackages(t *testing.T) {
	c := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer dmn_agt_x" {
			t.Errorf("auth = %q", r.Header.Get("Authorization"))
		}
		var raw map[string]json.RawMessage
		if err := json.NewDecoder(r.Body).Decode(&raw); err != nil {
			t.Error(err)
		}
		if _, ok := raw["packages"]; ok {
			t.Error("packages must be omitted when not due")
		}
		w.WriteHeader(http.StatusNoContent)
	})
	if err := c.Heartbeat(context.Background(), "dmn_agt_x", protocol.HeartbeatRequest{}); err != nil {
		t.Fatal(err)
	}
}

func TestTasks(t *testing.T) {
	c := newTestClient(t, func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, `{"tasks": [{"task_id": "t1", "kind": "noop"}]}`)
	})
	tasks, err := c.Tasks(context.Background(), "dmn_agt_x")
	if err != nil {
		t.Fatal(err)
	}
	if len(tasks) != 1 || tasks[0].Kind != "noop" {
		t.Errorf("tasks = %+v", tasks)
	}
}

func TestDoesNotFollowRedirects(t *testing.T) {
	leaked := false
	evil := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "" {
			leaked = true
		}
	}))
	t.Cleanup(evil.Close)
	c := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, evil.URL, http.StatusTemporaryRedirect)
	})
	if err := c.Heartbeat(context.Background(), "dmn_agt_x", protocol.HeartbeatRequest{}); err == nil {
		t.Error("a redirect must not count as success")
	}
	if leaked {
		t.Error("bearer token was sent to the redirect target")
	}
}

func TestUnexpectedStatusIncludesBodySnippet(t *testing.T) {
	c := newTestClient(t, func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusUnprocessableEntity)
		_, _ = io.WriteString(w, `{"detail": "bad metrics"}`)
	})
	err := c.Heartbeat(context.Background(), "t", protocol.HeartbeatRequest{})
	if err == nil || errors.Is(err, ErrUnauthorized) {
		t.Fatalf("err = %v", err)
	}
	if want := "bad metrics"; !strings.Contains(err.Error(), want) {
		t.Errorf("err %q lacks %q", err, want)
	}
}
