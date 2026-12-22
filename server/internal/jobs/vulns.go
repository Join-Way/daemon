package jobs

import (
	"context"
	"time"

	"github.com/riverqueue/river"

	"github.com/join-way/daemon/server/internal/vulns"
	"github.com/join-way/daemon/server/internal/vulnscan"
)

// Vulnerability matching (ADR-0006).

func newScanner(d Deps) *vulnscan.Scanner {
	osv, kev := d.OSV, d.KEV
	if osv == nil {
		osv = vulns.NewOSVClient("", nil)
	}
	if kev == nil {
		kev = vulns.NewKEVClient("", nil)
	}
	return &vulnscan.Scanner{Pool: d.Pool, OSV: osv, KEV: kev, Log: d.Log, Now: d.Now}
}

// VulnScanArgs scans the hosts that are due.
type VulnScanArgs struct{}

func (VulnScanArgs) Kind() string { return "scan_vulnerabilities" }
func (VulnScanArgs) InsertOpts() river.InsertOpts {
	o := periodicOpts(EveryVulnScan)
	o.Queue = QueueVulns
	return o
}

type vulnScanWorker struct {
	river.WorkerDefaults[VulnScanArgs]
	scanner *vulnscan.Scanner
	d       Deps
}

// Timeout covers the scans the run starts, far beyond River's one minute.
func (w *vulnScanWorker) Timeout(*river.Job[VulnScanArgs]) time.Duration { return 30 * time.Minute }

func (w *vulnScanWorker) Work(ctx context.Context, _ *river.Job[VulnScanArgs]) error {
	_, err := w.scanner.RunDue(ctx)
	return err
}

// RefreshKEVArgs reads the CISA catalog when it is a day old.
type RefreshKEVArgs struct{}

func (RefreshKEVArgs) Kind() string                 { return "refresh_kev" }
func (RefreshKEVArgs) InsertOpts() river.InsertOpts { return periodicOpts(EveryKEVCheck) }

type kevWorker struct {
	river.WorkerDefaults[RefreshKEVArgs]
	scanner *vulnscan.Scanner
}

func (w *kevWorker) Timeout(*river.Job[RefreshKEVArgs]) time.Duration { return 10 * time.Minute }

func (w *kevWorker) Work(ctx context.Context, _ *river.Job[RefreshKEVArgs]) error {
	_, err := w.scanner.RefreshKEV(ctx)
	return err
}
