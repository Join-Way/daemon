package collect

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

// Host is static-ish information about the machine.
type Host struct {
	Hostname     string `json:"hostname"`
	OS           string `json:"os"`
	Kernel       string `json:"kernel"`
	Arch         string `json:"arch"`
	AgentVersion string `json:"agent_version"`
	// OSID and OSVersionID are ID and VERSION_ID from os-release.
	OSID        string `json:"os_id,omitempty"`
	OSVersionID string `json:"os_version_id,omitempty"`
}

// Metrics is one sample. A source that cannot be read yields zero values:
// a partial heartbeat beats none.
type Metrics struct {
	UptimeSeconds     uint64  `json:"uptime_seconds"`
	Load1             float64 `json:"load1"`
	CPUCount          int     `json:"cpu_count"`
	MemTotalBytes     uint64  `json:"mem_total_bytes"`
	MemAvailableBytes uint64  `json:"mem_available_bytes"`
	DiskTotalBytes    uint64  `json:"disk_total_bytes"`
	DiskFreeBytes     uint64  `json:"disk_free_bytes"`
}

// Auth log sources, reported as the "auth_logs" capability.
const (
	AuthLogsJournald = "journald"
	AuthLogsAuthLog  = "auth.log"
	AuthLogsSecure   = "secure"
	AuthLogsNone     = "none"
)

// Collector reads host data relative to Root ("/" in production, a temp dir in tests).
type Collector struct {
	Root     string
	Run      Runner
	LookPath LookPath
	// Hostname and StatFS are injectable for tests.
	Hostname func() (string, error)
	StatFS   func(path string) (total, free uint64, err error)
}

// New returns a Collector for the real host.
func New() *Collector {
	return &Collector{
		Root:     "/",
		Run:      ExecRunner,
		LookPath: ExecLookPath,
		Hostname: os.Hostname,
		StatFS:   StatFS,
	}
}

func (c *Collector) path(p string) string {
	return filepath.Join(c.Root, filepath.FromSlash(p))
}

func (c *Collector) readString(p string) (string, error) {
	b, err := os.ReadFile(c.path(p))
	return string(b), err
}

// Host returns host facts. Fields that cannot be read are left empty.
func (c *Collector) Host(agentVersion string) Host {
	h := Host{Arch: runtime.GOARCH, AgentVersion: agentVersion}
	if name, err := c.Hostname(); err == nil {
		h.Hostname = name
	}
	if h.Hostname == "" {
		h.Hostname = "unknown"
	}
	for _, p := range []string{"/etc/os-release", "/usr/lib/os-release"} {
		b, err := os.ReadFile(c.path(p))
		if err != nil {
			continue
		}
		if fields, err := ParseOSRelease(bytes.NewReader(b)); err == nil {
			h.OS = OSName(fields)
			h.OSID, h.OSVersionID = fields["ID"], fields["VERSION_ID"]
			break
		}
	}
	if s, err := c.readString("/proc/sys/kernel/osrelease"); err == nil {
		h.Kernel = strings.TrimSpace(s)
	}
	return h
}

// Metrics samples the host. disk is the mount point to report (usually "/").
func (c *Collector) Metrics(disk string) Metrics {
	m := Metrics{CPUCount: runtime.NumCPU()}
	if s, err := c.readString("/proc/uptime"); err == nil {
		m.UptimeSeconds, _ = ParseUptime(s)
	}
	if s, err := c.readString("/proc/loadavg"); err == nil {
		m.Load1, _ = ParseLoadAvg(s)
	}
	if f, err := os.Open(c.path("/proc/meminfo")); err == nil {
		if mi, err := ParseMemInfo(f); err == nil {
			m.MemTotalBytes, m.MemAvailableBytes = mi.TotalBytes, mi.AvailableBytes
		}
		_ = f.Close()
	}
	if c.StatFS != nil {
		if total, free, err := c.StatFS(disk); err == nil {
			m.DiskTotalBytes, m.DiskFreeBytes = total, free
		}
	}
	return m
}

// PackageManager detects the package manager in use.
func (c *Collector) PackageManager() string {
	return DetectManager(c.LookPath)
}

// Packages lists installed packages with the detected manager.
func (c *Collector) Packages(ctx context.Context) ([]Package, error) {
	return ListPackages(ctx, c.Run, c.PackageManager())
}

// AuthLogs reports which auth log source the agent can actually read, by
// trying to read it, not by guessing from group membership. journald is
// preferred: on RHEL-family hosts /var/log/secure is root-only.
func (c *Collector) AuthLogs() string {
	for _, dir := range []string{"/var/log/journal", "/run/log/journal"} {
		if c.canReadJournal(c.path(dir)) {
			return AuthLogsJournald
		}
	}
	if canRead(c.path("/var/log/auth.log")) {
		return AuthLogsAuthLog
	}
	if canRead(c.path("/var/log/secure")) {
		return AuthLogsSecure
	}
	return AuthLogsNone
}

// canReadJournal reports whether any *.journal file under dir/<machine-id>/ is readable.
func (c *Collector) canReadJournal(dir string) bool {
	matches, err := filepath.Glob(filepath.Join(dir, "*", "*.journal"))
	if err != nil {
		return false
	}
	for _, m := range matches {
		if canRead(m) {
			return true
		}
	}
	return false
}

func canRead(path string) bool {
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer func() { _ = f.Close() }()
	var b [1]byte
	_, err = f.Read(b[:])
	return err == nil || errors.Is(err, io.EOF)
}

// Capabilities reports what the agent can observe on this host. port_owners
// and helper are false until those features exist and are granted.
func (c *Collector) Capabilities() map[string]any {
	return map[string]any{
		"auth_logs":       c.AuthLogs(),
		"packages":        c.PackageManager(),
		"port_owners":     false,
		"listening_ports": canRead(c.path("/proc/net/tcp")),
		"helper":          false,
	}
}
