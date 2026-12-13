// Command daemon-agent is the host agent for daemon.
//
//	daemon-agent [run] [flags]          enroll on first run, then heartbeat (default)
//	daemon-agent keygen -out FILE       create an operator keypair (operator's machine)
//	daemon-agent pin-key [-operator-keys FILE] PUBKEY
//	                                    pin an operator public key on this host (root)
//	daemon-agent version
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"runtime"
	"syscall"
	"time"

	"github.com/join-way/daemon/agent/internal/agent"
	"github.com/join-way/daemon/agent/internal/keys"
	"github.com/join-way/daemon/agent/internal/state"
)

// version is set at build time with -ldflags "-X main.version=…".
var version = "dev"

// Exit codes. exitReenroll lets systemd stop restarting (RestartPreventExitStatus=3).
const (
	exitOK       = 0
	exitError    = 1
	exitUsage    = 2
	exitReenroll = 3
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	cmd := "run"
	if len(args) > 0 && len(args[0]) > 0 && args[0][0] != '-' {
		cmd, args = args[0], args[1:]
	}
	switch cmd {
	case "run":
		return runAgent(args, stderr)
	case "keygen":
		return keygen(args, stdout, stderr)
	case "pin-key":
		return pinKey(args, stdout, stderr)
	case "version":
		_, _ = fmt.Fprintln(stdout, version)
		return exitOK
	case "help":
		_, _ = fmt.Fprint(stdout, usage)
		return exitOK
	default:
		_, _ = fmt.Fprintf(stderr, "unknown command %q\n\n%s", cmd, usage)
		return exitUsage
	}
}

const usage = `Usage:
  daemon-agent [run] [flags]            enroll on first run, then send heartbeats
  daemon-agent keygen -out FILE         create an operator keypair (run on YOUR machine)
  daemon-agent pin-key [-operator-keys FILE] KEY pin an operator public key on this host (root)
  daemon-agent version

Run "daemon-agent <command> -h" for flags.
`

func envOr(name, def string) string {
	if v, ok := os.LookupEnv(name); ok && v != "" {
		return v
	}
	return def
}

func runAgent(args []string, stderr io.Writer) int {
	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var cfg agent.Config
	showVersion := fs.Bool("version", false, "print version and exit")
	fs.StringVar(&cfg.Server, "server", envOr("DAEMON_SERVER", ""), "daemon-server URL, https (env DAEMON_SERVER)")
	fs.StringVar(&cfg.EnrollToken, "enroll-token", envOr("DAEMON_ENROLL_TOKEN", ""), "enrollment token, first run only (env DAEMON_ENROLL_TOKEN)")
	fs.StringVar(&cfg.StatePath, "state", state.DefaultPath, "agent identity file")
	fs.StringVar(&cfg.KeysPath, "operator-keys", keys.DefaultPath, "pinned operator keys file (read-only for the agent)")
	fs.StringVar(&cfg.Disk, "disk", "/", "mount point to report disk usage for")
	fs.DurationVar(&cfg.Interval, "interval", 30*time.Second, "heartbeat interval")
	fs.DurationVar(&cfg.InventoryInterval, "inventory-interval", time.Hour, "package inventory interval")
	fs.BoolVar(&cfg.Once, "once", false, "send one heartbeat and exit (tests an install)")
	fs.BoolVar(&cfg.AllowHTTP, "allow-http", false, "allow plain http to a non-loopback server (insecure, testing only)")
	if err := fs.Parse(args); err != nil {
		return exitUsage
	}
	if *showVersion {
		_, _ = fmt.Fprintln(stderr, version)
		return exitOK
	}
	if fs.NArg() > 0 {
		_, _ = fmt.Fprintf(stderr, "unexpected arguments: %v\n", fs.Args())
		return exitUsage
	}
	if cfg.Interval < time.Second || cfg.InventoryInterval < cfg.Interval {
		_, _ = fmt.Fprintln(stderr, "-interval must be >= 1s and -inventory-interval >= -interval")
		return exitUsage
	}
	cfg.Version = version
	cfg.Logger = slog.New(slog.NewTextHandler(stderr, nil))

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	err := agent.Run(ctx, cfg)
	switch {
	case err == nil:
		return exitOK
	case errors.Is(err, agent.ErrReenroll):
		cfg.Logger.Error("stopping", "err", err)
		return exitReenroll
	default:
		cfg.Logger.Error("stopping", "err", err)
		return exitError
	}
}

func keygen(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("keygen", flag.ContinueOnError)
	fs.SetOutput(stderr)
	out := fs.String("out", "operator.key", "where to write the PRIVATE key (mode 0600, never overwritten)")
	if err := fs.Parse(args); err != nil {
		return exitUsage
	}
	pub, priv, err := keys.Generate(nil)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "keygen:", err)
		return exitError
	}
	pem, err := keys.MarshalPrivateKey(priv)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "keygen:", err)
		return exitError
	}
	f, err := os.OpenFile(*out, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "keygen:", err)
		return exitError
	}
	if _, err := f.Write(pem); err != nil {
		_ = f.Close()
		_, _ = fmt.Fprintln(stderr, "keygen:", err)
		return exitError
	}
	if err := f.Close(); err != nil {
		_, _ = fmt.Fprintln(stderr, "keygen:", err)
		return exitError
	}
	_, _ = fmt.Fprintf(stdout, `Private key written to %s. Keep it off the daemon server.

Public key (pass to the installer as --operator-key):
  %s

Fingerprint (check it matches on every host you pin it on):
  %s
`, *out, keys.EncodePublicKey(pub), keys.Fingerprint(pub))
	return exitOK
}

func pinKey(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("pin-key", flag.ContinueOnError)
	fs.SetOutput(stderr)
	path := fs.String("operator-keys", keys.DefaultPath, "pinned operator keys file")
	if err := fs.Parse(args); err != nil {
		return exitUsage
	}
	raw := envOr("DAEMON_OPERATOR_KEY", "")
	switch fs.NArg() {
	case 0:
	case 1:
		raw = fs.Arg(0)
	default:
		_, _ = fmt.Fprintln(stderr, "pin-key takes one public key")
		return exitUsage
	}
	if raw == "" {
		_, _ = fmt.Fprintln(stderr, "pin-key: give the operator public key as an argument or DAEMON_OPERATOR_KEY")
		return exitUsage
	}
	pub, err := keys.ParsePublicKey(raw)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "pin-key:", err)
		return exitError
	}
	if runtime.GOOS == "linux" && os.Geteuid() != 0 && *path == keys.DefaultPath {
		_, _ = fmt.Fprintln(stderr, "pin-key: must run as root: pinned keys are root-owned so a compromised agent cannot change them")
		return exitError
	}
	changed, err := keys.Pin(*path, pub)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "pin-key:", err)
		return exitError
	}
	verb := "Pinned"
	if !changed {
		verb = "Already pinned"
	}
	_, _ = fmt.Fprintf(stdout, "%s %s in %s\n", verb, keys.Fingerprint(pub), *path)
	return exitOK
}
