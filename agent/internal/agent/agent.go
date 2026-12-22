// Package agent runs the daemon-agent loop: enroll once, then heartbeat,
// send the package inventory when due, and poll for tasks.
package agent

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/join-way/daemon/agent/internal/client"
	"github.com/join-way/daemon/agent/internal/collect"
	"github.com/join-way/daemon/agent/internal/keys"
	"github.com/join-way/daemon/agent/internal/state"
	"github.com/join-way/daemon/protocol"
)

// ErrReenroll means the server rejected the agent token. The agent stops and a
// human must re-enroll the host; it never re-enrolls on its own.
var ErrReenroll = errors.New("agent token rejected by the server; re-enrollment required")

// Config configures Run.
type Config struct {
	Server            string
	AllowHTTP         bool
	EnrollToken       string
	StatePath         string
	KeysPath          string
	Disk              string
	Interval          time.Duration
	InventoryInterval time.Duration
	Once              bool
	Version           string
	Collector         *collect.Collector
	Logger            *slog.Logger
}

// basicRetry is how long the agent keeps to the basic form after the server
// refused the full one, before it tries the full one again. A restart tries it
// at once.
const basicRetry = time.Hour

type runner struct {
	cfg           Config
	log           *slog.Logger
	api           *client.Client
	st            state.State
	pinned        []keys.Key
	lastInventory time.Time
	// packageStamp is collect.PackageStateStamp at the last inventory.
	packageStamp time.Time
	// sentPorts is the last report of listening ports the server accepted;
	// nil means the next heartbeat carries one.
	sentPorts *collect.PortsReport
	// basicUntil is set while the server is older than this agent: until then
	// heartbeats have the basic form. Zero means the full form.
	basicUntil time.Time
}

// Run enrolls if needed and then runs the heartbeat loop until ctx is done.
// With cfg.Once it sends one heartbeat (with inventory), polls tasks once and returns.
func Run(ctx context.Context, cfg Config) error {
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	if cfg.Collector == nil {
		cfg.Collector = collect.New()
	}
	r := &runner{cfg: cfg, log: cfg.Logger}

	if err := r.ensureEnrolled(ctx); err != nil {
		return err
	}
	r.loadKeys()

	if cfg.Once {
		if err := r.tick(ctx); err != nil {
			return err
		}
		if r.basicUntil.IsZero() {
			r.log.Info("heartbeat sent", "agent_id", r.st.AgentID)
		} else {
			r.log.Info("basic heartbeat sent", "agent_id", r.st.AgentID)
		}
		return nil
	}

	r.log.Info("agent started", "agent_id", r.st.AgentID, "server", r.st.Server,
		"interval", cfg.Interval, "inventory_interval", cfg.InventoryInterval)
	ticker := time.NewTicker(cfg.Interval)
	defer ticker.Stop()
	for {
		if err := r.tick(ctx); err != nil {
			if errors.Is(err, ErrReenroll) {
				return err
			}
			r.log.Warn("heartbeat failed; will retry", "err", err)
		}
		select {
		case <-ctx.Done():
			r.log.Info("agent stopping")
			return nil
		case <-ticker.C:
		}
	}
}

func (r *runner) ensureEnrolled(ctx context.Context) error {
	st, err := state.Load(r.cfg.StatePath)
	switch {
	case err == nil:
		if r.cfg.Server != "" {
			u, err := client.ValidateServerURL(r.cfg.Server, r.cfg.AllowHTTP)
			if err != nil {
				return err
			}
			if u.String() != st.Server {
				return fmt.Errorf("this host is enrolled with %s, not %s; to move it, remove %s and enroll again",
					st.Server, u, r.cfg.StatePath)
			}
		}
		u, err := client.ValidateServerURL(st.Server, r.cfg.AllowHTTP)
		if err != nil {
			return fmt.Errorf("state file: %w", err)
		}
		r.st, r.api = st, client.New(u, r.cfg.Version)
		return nil
	case !errors.Is(err, state.ErrNotEnrolled):
		return err
	}

	if r.cfg.Server == "" || r.cfg.EnrollToken == "" {
		return errors.New("not enrolled: first run needs -server and -enroll-token (or DAEMON_SERVER and DAEMON_ENROLL_TOKEN)")
	}
	u, err := client.ValidateServerURL(r.cfg.Server, r.cfg.AllowHTTP)
	if err != nil {
		return err
	}
	api := client.New(u, r.cfg.Version)
	host := client.HostInfo(r.cfg.Collector.Host(r.cfg.Version))
	reg, err := api.Register(ctx, r.cfg.EnrollToken, host)
	// An older server refuses new host fields. The first heartbeat warns about it.
	if errors.Is(err, client.ErrRejected) {
		reg, err = api.Register(ctx, r.cfg.EnrollToken, client.BasicHost(host))
	}
	if err != nil {
		if errors.Is(err, client.ErrUnauthorized) {
			return errors.New("enrollment rejected: the enrollment token is wrong or expired")
		}
		return fmt.Errorf("enroll: %w", err)
	}
	// Enrollment writes the identity and nothing else. Operator keys are never
	// taken from a server response (ADR-0001).
	st = state.State{Server: u.String(), AgentID: reg.AgentId, AgentToken: reg.AgentToken}
	if err := state.Save(r.cfg.StatePath, st); err != nil {
		return fmt.Errorf("save state: %w", err)
	}
	r.log.Info("enrolled", "agent_id", st.AgentID, "server", st.Server)
	r.st, r.api = st, api
	return nil
}

// loadKeys reads the pinned operator keys. A broken file is treated as "no
// keys": the host stays read-only, which is the safe direction to fail in.
func (r *runner) loadKeys() {
	pinned, err := keys.Load(r.cfg.KeysPath)
	if err != nil {
		r.log.Error("operator keys file is invalid; refusing all mutating tasks", "path", r.cfg.KeysPath, "err", err)
		pinned = nil
	}
	if len(pinned) == 0 {
		r.log.Info("no operator keys pinned: this host is read-only", "path", r.cfg.KeysPath)
	}
	r.pinned = pinned
}

func (r *runner) tick(ctx context.Context) error {
	c := r.cfg.Collector
	caps := c.Capabilities()
	req := protocol.HeartbeatRequest{
		Host:         client.HostInfo(c.Host(r.cfg.Version)),
		Metrics:      client.Metrics(c.Metrics(r.cfg.Disk)),
		Capabilities: &caps,
	}
	// Reading the ports is cheap, so it happens on every heartbeat; they are
	// sent when they changed and with each inventory.
	ports := c.ListeningPorts()
	stamp := c.PackageStateStamp()
	basic := time.Now().Before(r.basicUntil)
	if !basic && !r.basicUntil.IsZero() {
		// Time to try the full form again. It must carry everything: a server
		// would accept one without the new fields however old it is.
		r.lastInventory, r.sentPorts = time.Time{}, nil
	}
	inventoryDue := r.lastInventory.IsZero() || time.Since(r.lastInventory) >= r.cfg.InventoryInterval ||
		!stamp.Equal(r.packageStamp)
	if inventoryDue {
		pkgs, err := c.Packages(ctx)
		if err != nil {
			r.log.Warn("package inventory unavailable", "err", err)
		} else {
			wire := client.Packages(pkgs)
			req.Packages = &wire
		}
		// Pending updates and the reboot state travel with the inventory.
		if rep := c.Updates(ctx, pkgs); rep != nil {
			if rep.Error != "" {
				r.log.Warn("pending updates unavailable", "manager", rep.Manager, "err", rep.Error)
			}
			req.Updates = client.Updates(rep)
		}
	}

	// The basic form has no ports.
	if !basic && (inventoryDue || r.sentPorts == nil || !ports.Equal(*r.sentPorts)) {
		if ports.Error != "" {
			r.log.Warn("listening ports unavailable", "err", ports.Error)
		}
		req.ListeningPorts = client.ListeningPorts(ports)
	}

	sent, err := r.heartbeat(ctx, req, basic)
	if err != nil {
		if req.ListeningPorts != nil {
			r.sentPorts = nil // the server may not have it: send it again
		}
		return r.wrap(err)
	}
	if sent.ListeningPorts != nil {
		r.sentPorts = &ports
	}
	if sent.Packages != nil {
		r.lastInventory, r.packageStamp = time.Now(), stamp
	}

	tasks, err := r.api.Tasks(ctx, r.st.AgentToken)
	if err != nil {
		return r.wrap(err)
	}
	for _, t := range tasks {
		if err := Authorize(t, r.pinned); err != nil {
			r.log.Warn("task refused", "task_id", t.TaskId, "kind", t.Kind, "reason", err)
			continue
		}
		// No task kinds are implemented yet; Authorize refuses everything.
	}
	return nil
}

// heartbeat sends req, in the basic form if basic is set or if the server
// refuses the full one, and returns what the server accepted.
func (r *runner) heartbeat(ctx context.Context, req protocol.HeartbeatRequest, basic bool) (protocol.HeartbeatRequest, error) {
	var refused error
	if !basic {
		refused = r.api.Heartbeat(ctx, r.st.AgentToken, req)
		if !errors.Is(refused, client.ErrRejected) {
			if refused == nil && !r.basicUntil.IsZero() {
				r.log.Info("the server accepts full heartbeats again")
				r.basicUntil = time.Time{}
			}
			return req, refused
		}
	}
	req = client.BasicHeartbeat(req)
	if err := r.api.Heartbeat(ctx, r.st.AgentToken, req); err != nil {
		return req, err
	}
	if refused != nil {
		if r.basicUntil.IsZero() {
			r.log.Warn("the server is older than this agent; upgrade the server. "+
				"Until then only basic heartbeats are sent", "err", refused)
		}
		r.basicUntil = time.Now().Add(basicRetry)
	}
	return req, nil
}

func (r *runner) wrap(err error) error {
	if errors.Is(err, client.ErrUnauthorized) {
		r.log.Error("the server rejected this agent's token. Re-enroll the host: stop the service, "+
			"remove the state file and run once with -enroll-token.", "state", r.cfg.StatePath)
		return fmt.Errorf("%w: %w", ErrReenroll, err)
	}
	return err
}
