package api

import (
	"net/http"
	"testing"
	"time"
)

// wrongTokensAllowed mirrors the limiter's burst; the limiter's own tests
// cover its details.
const wrongTokensAllowed = 10

func TestWrongAdminTokensAreLimited(t *testing.T) {
	now := time.Now()
	e := newEnvAt(t, func() time.Time { return now })
	_, agentToken := e.register("web-1")

	// Requests without a token are not guesses.
	for range 2 * wrongTokensAllowed {
		if status, _, _ := e.do("GET", "/api/v1/agents", "", nil); status != http.StatusUnauthorized {
			t.Fatalf("no token: %d", status)
		}
	}
	for range wrongTokensAllowed {
		if status, _, _ := e.do("GET", "/api/v1/agents", "wrong-token", nil); status != http.StatusUnauthorized {
			t.Fatalf("wrong token: %d", status)
		}
	}
	// Every admin operation shares the limit, and the right token is refused too.
	status, body, header := e.do("GET", "/api/v1/alerts", adminToken, nil)
	if status != http.StatusTooManyRequests || header.Get("Retry-After") != "30" || body["detail"] == "" {
		t.Fatalf("limited: %d %v, Retry-After %q", status, body, header.Get("Retry-After"))
	}
	// Monitoring and enrollment go on from the same address.
	if status := e.heartbeat(agentToken, nil); status != http.StatusNoContent {
		t.Fatalf("heartbeat while limited: %d", status)
	}
	e.register("web-2")

	now = now.Add(30 * time.Second)
	if status, _, _ := e.do("GET", "/api/v1/agents", adminToken, nil); status != http.StatusOK {
		t.Fatalf("after the wait: %d", status)
	}
}

func TestWrongEnrollmentTokensAreLimited(t *testing.T) {
	now := time.Now()
	e := newEnvAt(t, func() time.Time { return now })
	register := func(token string) (int, http.Header) {
		status, _, header := e.do("POST", "/api/v1/agents/register", "", map[string]any{
			"enroll_token": token, "host": host,
		})
		return status, header
	}
	for range wrongTokensAllowed {
		if status, _ := register("wrong-token-0123456789"); status != http.StatusUnauthorized {
			t.Fatalf("wrong token: %d", status)
		}
	}
	status, header := register(enrollToken)
	if status != http.StatusTooManyRequests || header.Get("Retry-After") != "30" {
		t.Fatalf("limited: %d, Retry-After %q", status, header.Get("Retry-After"))
	}
	if n := e.count("SELECT count(*) FROM agents"); n != 0 {
		t.Fatalf("%d agents were registered while limited", n)
	}
	if status, _, _ := e.do("GET", "/api/v1/agents", adminToken, nil); status != http.StatusOK {
		t.Fatalf("the dashboard has its own limit: %d", status)
	}
	now = now.Add(30 * time.Second)
	if status, _ := register(enrollToken); status != http.StatusCreated {
		t.Fatalf("after the wait: %d", status)
	}
}

// doFrom sends a GET with a bearer token and an X-Forwarded-For header. The
// test server's peer is loopback, so the header is honored.
func (e *env) doFrom(path, token, forwardedFor string) int {
	e.t.Helper()
	req, err := http.NewRequest("GET", e.url+path, nil)
	if err != nil {
		e.t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("X-Forwarded-For", forwardedFor)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	_ = resp.Body.Close()
	return resp.StatusCode
}

func TestRateLimitIsPerClientAddress(t *testing.T) {
	now := time.Now()
	e := newEnvAt(t, func() time.Time { return now })
	const attacker, other = "203.0.113.7", "203.0.113.8"
	for range wrongTokensAllowed {
		if status := e.doFrom("/api/v1/agents", "wrong-token", attacker); status != http.StatusUnauthorized {
			t.Fatalf("wrong token: %d", status)
		}
	}
	if status := e.doFrom("/api/v1/agents", adminToken, attacker); status != http.StatusTooManyRequests {
		t.Fatalf("limited address: %d", status)
	}
	if status := e.doFrom("/api/v1/agents", adminToken, other); status != http.StatusOK {
		t.Fatalf("another address: %d", status)
	}
	// Only the last entry counts, so a forged first one does not help.
	if status := e.doFrom("/api/v1/agents", adminToken, other+", "+attacker); status != http.StatusTooManyRequests {
		t.Fatalf("forged first entry: %d", status)
	}
}
