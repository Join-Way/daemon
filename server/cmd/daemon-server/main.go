// Command daemon-server is the daemon control plane: the API for agents and
// the dashboard, the embedded web UI and the background jobs, in one binary.
//
//	daemon-server [serve]                     run the server (default)
//	daemon-server migrate [up|down|reset|status]
//	daemon-server healthcheck                 exit 0 if the local server is healthy
//	daemon-server version
//
// Configuration comes from DAEMON_* environment variables (see README).
package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/join-way/daemon/server/internal/alerts"
	"github.com/join-way/daemon/server/internal/api"
	"github.com/join-way/daemon/server/internal/config"
	"github.com/join-way/daemon/server/internal/db"
	"github.com/join-way/daemon/server/internal/jobs"
	"github.com/join-way/daemon/server/internal/webui"
)

// version is set at build time with -ldflags "-X main.version=…".
var version = "dev"

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	cmd := "serve"
	if len(args) > 0 {
		cmd, args = args[0], args[1:]
	}
	log := slog.New(slog.NewJSONHandler(stdout, nil)).With("app", "daemon-server")
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	var err error
	switch cmd {
	case "serve":
		err = serve(ctx, log)
	case "migrate":
		err = migrate(ctx, log, args, stdout)
	case "healthcheck":
		err = healthcheck(ctx, os.Getenv("DAEMON_LISTEN_ADDR"))
	case "version", "-version", "--version":
		_, _ = fmt.Fprintln(stdout, version)
		return 0
	case "-h", "-help", "--help", "help":
		_, _ = fmt.Fprintln(stdout, "usage: daemon-server [serve | migrate [up|down|reset|status] | healthcheck | version]")
		return 0
	default:
		_, _ = fmt.Fprintf(stderr, "unknown command %q; see daemon-server help\n", cmd)
		return 2
	}
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "daemon-server %s: %v\n", cmd, err)
		return 1
	}
	return 0
}

// healthcheck asks the server on this host for /healthz. The container image
// has no shell or curl, so its HEALTHCHECK runs this.
func healthcheck(ctx context.Context, listenAddr string) error {
	if listenAddr == "" {
		listenAddr = config.DefaultListenAddr
	}
	_, port, err := net.SplitHostPort(listenAddr)
	if err != nil {
		return fmt.Errorf("DAEMON_LISTEN_ADDR: %w", err)
	}
	if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
		return fmt.Errorf("DAEMON_LISTEN_ADDR: bad port %q", port)
	}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	// Always loopback; only the (numeric) port comes from the environment.
	url := "http://" + net.JoinHostPort("127.0.0.1", port) + "/healthz"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil) //nolint:gosec // loopback only, see above
	if err != nil {
		return err
	}
	resp, err := http.DefaultClient.Do(req) //nolint:gosec // loopback only, see above
	if err != nil {
		return err
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("/healthz returned %d", resp.StatusCode)
	}
	return nil
}

func loadConfig() (config.Config, error) {
	return config.FromEnv(os.LookupEnv)
}

// connect retries for a while: in docker compose the database may still be
// starting when the server does.
func connect(ctx context.Context, url string, log *slog.Logger) (*pgxpool.Pool, error) {
	deadline := time.Now().Add(60 * time.Second)
	for {
		pool, err := db.Open(ctx, url)
		if err == nil {
			return pool, nil
		}
		if time.Now().After(deadline) || ctx.Err() != nil {
			return nil, err
		}
		log.Warn("database not reachable yet, retrying", "error", err)
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(2 * time.Second):
		}
	}
}

func migrate(ctx context.Context, log *slog.Logger, args []string, out io.Writer) error {
	action := "up"
	if len(args) > 0 {
		action = args[0]
	}
	// migrate needs only the database, not the tokens.
	url := os.Getenv("DAEMON_DATABASE_URL")
	if url == "" {
		return errors.New("DAEMON_DATABASE_URL is required")
	}
	pool, err := connect(ctx, url, log)
	if err != nil {
		return err
	}
	defer pool.Close()
	m, err := db.NewMigrator(pool)
	if err != nil {
		return err
	}
	defer func() { _ = m.Close() }()
	switch action {
	case "up":
		return m.Up(ctx, log)
	case "down":
		return m.Down(ctx)
	case "reset":
		return m.Reset(ctx)
	case "status":
		st, err := m.Status(ctx)
		if err != nil {
			return err
		}
		for _, s := range st {
			applied := "pending"
			if s.State == "applied" {
				applied = "applied " + s.AppliedAt.UTC().Format(time.RFC3339)
			}
			_, _ = fmt.Fprintf(out, "%05d  %-40s %s\n", s.Source.Version, s.Source.Path, applied)
		}
		return nil
	default:
		return fmt.Errorf("unknown migrate action %q (up, down, reset, status)", action)
	}
}

func serve(ctx context.Context, log *slog.Logger) error {
	cfg, err := loadConfig()
	if err != nil {
		return err
	}
	pool, err := connect(ctx, cfg.DatabaseURL, log)
	if err != nil {
		return err
	}
	defer pool.Close()

	if cfg.AutoMigrate {
		m, err := db.NewMigrator(pool)
		if err != nil {
			return err
		}
		err = m.Up(ctx, log)
		_ = m.Close()
		if err != nil {
			return err
		}
	}

	userAgent := "daemon-server/" + version
	var sender alerts.Sender
	if cfg.TelegramEnabled() {
		sender = alerts.Telegram{Client: &http.Client{}, Token: cfg.TelegramToken, ChatID: cfg.TelegramChat}
	}
	river, err := jobs.NewClient(jobs.Deps{
		Pool: pool, Config: cfg, Probes: jobs.DefaultProbes(userAgent), Sender: sender, Log: log,
	})
	if err != nil {
		return err
	}
	if err := river.Start(ctx); err != nil {
		return err
	}

	handler, err := api.NewHandler(&api.Server{Pool: pool, Config: cfg, Log: log}, webui.Handler(cfg.APIDocs))
	if err != nil {
		return err
	}
	srv := &http.Server{
		Addr:              cfg.ListenAddr,
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       60 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       120 * time.Second,
	}
	errc := make(chan error, 1)
	go func() { errc <- srv.ListenAndServe() }()
	log.Info("listening", "addr", cfg.ListenAddr, "version", version,
		"telegram", cfg.TelegramEnabled(), "api_docs", cfg.APIDocs, "vuln_scan", cfg.VulnScan)

	select {
	case err := <-errc:
		_ = river.Stop(context.Background())
		return err
	case <-ctx.Done():
	}
	log.Info("shutting down")
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	httpErr := srv.Shutdown(shutdownCtx)
	// Cancelling ctx already cancelled the running jobs (River), a long scan
	// included: its host stays due and the next start resumes it.
	jobsErr := river.Stop(shutdownCtx)
	return errors.Join(httpErr, jobsErr)
}
