// Package client talks to the daemon-server API v1. The agent always
// initiates; the server never connects to the host.
package client

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/join-way/daemon/agent/internal/collect"
)

// maxResponseBytes caps how much of a response body the agent will read.
const maxResponseBytes = 1 << 20

// ErrUnauthorized means the server rejected the agent's credentials. The agent
// must stop and ask for re-enrollment; it never re-enrolls on its own.
var ErrUnauthorized = errors.New("server rejected the agent credentials (401)")

// RegisterResponse is returned once at enrollment.
type RegisterResponse struct {
	AgentID    string `json:"agent_id"`
	AgentToken string `json:"agent_token"`
}

// HeartbeatRequest is one heartbeat. Packages is nil except when an inventory is due.
type HeartbeatRequest struct {
	Host         collect.Host      `json:"host"`
	Metrics      collect.Metrics   `json:"metrics"`
	Capabilities map[string]any    `json:"capabilities"`
	Packages     []collect.Package `json:"packages,omitempty"`
}

// Task is a unit of work. Mutating kinds carry an operator-signed envelope
// that the agent verifies against its pinned keys; the server only relays it.
type Task struct {
	TaskID      string         `json:"task_id"`
	Kind        string         `json:"kind"`
	Payload     map[string]any `json:"payload,omitempty"`
	EnvelopeB64 string         `json:"envelope_b64,omitempty"`
	KeyID       string         `json:"key_id,omitempty"`
	SigB64      string         `json:"sig_b64,omitempty"`
}

// Client is an API v1 client.
type Client struct {
	base      *url.URL
	http      *http.Client
	userAgent string
}

// ValidateServerURL requires https, except for loopback hosts (local
// development and CI) or when allowHTTP is set explicitly.
func ValidateServerURL(raw string, allowHTTP bool) (*url.URL, error) {
	u, err := url.Parse(strings.TrimRight(raw, "/"))
	if err != nil {
		return nil, fmt.Errorf("server URL: %w", err)
	}
	if u.Host == "" {
		return nil, fmt.Errorf("server URL %q has no host", raw)
	}
	switch u.Scheme {
	case "https":
	case "http":
		if !allowHTTP && !isLoopback(u.Hostname()) {
			return nil, fmt.Errorf("server URL %q must use https (tokens would travel in clear text)", raw)
		}
	default:
		return nil, fmt.Errorf("server URL %q: unsupported scheme %q", raw, u.Scheme)
	}
	if u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return nil, fmt.Errorf("server URL %q must not contain credentials, a query or a fragment", raw)
	}
	return u, nil
}

func isLoopback(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// New returns a client for an already validated server URL.
func New(base *url.URL, version string) *Client {
	return &Client{
		base: base,
		http: &http.Client{
			Timeout: 30 * time.Second,
			// Never follow redirects: a redirect could send the bearer token elsewhere.
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
		userAgent: "daemon-agent/" + version,
	}
}

// Register enrolls this host and returns its identity.
func (c *Client) Register(ctx context.Context, enrollToken string, host collect.Host) (RegisterResponse, error) {
	body := map[string]any{"enroll_token": enrollToken, "host": host}
	var out RegisterResponse
	if err := c.do(ctx, http.MethodPost, "/api/v1/agents/register", "", body, http.StatusCreated, &out); err != nil {
		return RegisterResponse{}, err
	}
	if out.AgentID == "" || out.AgentToken == "" {
		return RegisterResponse{}, errors.New("register: server returned an empty identity")
	}
	return out, nil
}

// Heartbeat sends host info and metrics.
func (c *Client) Heartbeat(ctx context.Context, token string, req HeartbeatRequest) error {
	return c.do(ctx, http.MethodPost, "/api/v1/agents/heartbeat", token, req, http.StatusNoContent, nil)
}

// Tasks polls for pending tasks.
func (c *Client) Tasks(ctx context.Context, token string) ([]Task, error) {
	var out struct {
		Tasks []Task `json:"tasks"`
	}
	if err := c.do(ctx, http.MethodGet, "/api/v1/agents/tasks", token, nil, http.StatusOK, &out); err != nil {
		return nil, err
	}
	return out.Tasks, nil
}

func (c *Client) do(ctx context.Context, method, path, token string, in any, want int, out any) error {
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return err
		}
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.base.String()+path, body)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", c.userAgent)
	req.Header.Set("Accept", "application/json")
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}

	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes))
	if err != nil {
		return err
	}

	if resp.StatusCode == http.StatusUnauthorized {
		return fmt.Errorf("%s %s: %w", method, path, ErrUnauthorized)
	}
	if resp.StatusCode != want {
		return fmt.Errorf("%s %s: unexpected status %d: %s", method, path, resp.StatusCode, snippet(data))
	}
	if out != nil {
		if err := json.Unmarshal(data, out); err != nil {
			return fmt.Errorf("%s %s: decode response: %w", method, path, err)
		}
	}
	return nil
}

func snippet(b []byte) string {
	const max = 300
	s := strings.TrimSpace(string(b))
	if len(s) > max {
		s = s[:max] + "…"
	}
	return s
}
