// Package jobs runs daemon-server's background work on River, a job queue
// stored in PostgreSQL (ADR-0002): site checks, alert evaluation, Telegram
// delivery, metric rollups and retention. Periodic jobs are scheduled by the
// elected River leader, so with several server replicas each runs once.
package jobs

import (
	"context"
	"log/slog"
	"net/http"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/riverqueue/river"
	"github.com/riverqueue/river/riverdriver/riverpgxv5"

	"github.com/join-way/daemon/server/internal/alerts"
	"github.com/join-way/daemon/server/internal/checks"
	"github.com/join-way/daemon/server/internal/config"
	"github.com/join-way/daemon/server/internal/db"
	"github.com/join-way/daemon/server/internal/vulns"
)

// QueueChecks runs site probes, apart from the default queue so that slow
// sites never delay alerts.
const QueueChecks = "checks"

// QueueVulns runs vulnerability scans, one at a time: polite to OSV, and apart
// from the default queue so that a long scan never delays alerts.
const QueueVulns = "vulns"

// Intervals of the periodic jobs.
const (
	EveryEnqueueChecks = 5 * time.Second
	EveryEvaluate      = 15 * time.Second
	EveryDeliver       = 5 * time.Second
	EveryRollup        = 5 * time.Minute
	EveryRetention     = time.Hour
	EveryVulnScan      = time.Minute
	// The catalog is read once a day; a failed read is retried this often.
	EveryKEVCheck = time.Hour
)

const (
	checksPerClaim     = 100
	notificationsBatch = 20
)

// Deps are what the workers need.
type Deps struct {
	Pool   *pgxpool.Pool
	Config config.Config
	Probes Probes
	Sender alerts.Sender // nil when Telegram is not configured
	// OSV and KEV are the vulnerability data sources; nil means the public
	// ones. Neither is used when Config.VulnScan is false.
	OSV *vulns.OSVClient
	KEV *vulns.KEVClient
	Log *slog.Logger
	Now func() time.Time
}

// DefaultProbes are the real network probes.
func DefaultProbes(userAgent string) Probes {
	client := checks.NewHTTPClient(userAgent)
	lookup := checks.NewDomainLookup(&http.Client{Timeout: checks.ProbeTimeout})
	return Probes{
		HTTP: func(ctx context.Context, url string) checks.HTTPResult {
			return checks.ProbeHTTP(ctx, client, url)
		},
		CertExpiry:   checks.CertExpiry,
		DomainExpiry: lookup.Expiry,
	}
}

// NewClient builds the River client with every worker and periodic job.
// Call Start on it to begin working.
func NewClient(d Deps) (*river.Client[pgx.Tx], error) {
	if d.Now == nil {
		d.Now = time.Now
	}
	workers := river.NewWorkers()
	river.AddWorker(workers, &enqueueChecksWorker{d: d})
	river.AddWorker(workers, &checkSiteWorker{d: d})
	river.AddWorker(workers, &evaluateAlertsWorker{d: d})
	river.AddWorker(workers, &deliverNotificationsWorker{d: d})
	river.AddWorker(workers, &rollupWorker{d: d})
	river.AddWorker(workers, &retentionWorker{d: d})

	periodic := func(every time.Duration, args river.JobArgs) *river.PeriodicJob {
		return river.NewPeriodicJob(river.PeriodicInterval(every),
			func() (river.JobArgs, *river.InsertOpts) { return args, nil },
			&river.PeriodicJobOpts{RunOnStart: true})
	}
	queues := map[string]river.QueueConfig{
		river.QueueDefault: {MaxWorkers: 4},
		QueueChecks:        {MaxWorkers: 10},
	}
	jobs := []*river.PeriodicJob{
		periodic(EveryEnqueueChecks, EnqueueChecksArgs{}),
		periodic(EveryEvaluate, EvaluateAlertsArgs{}),
		periodic(EveryDeliver, DeliverNotificationsArgs{}),
		periodic(EveryRollup, RollupArgs{}),
		periodic(EveryRetention, RetentionArgs{}),
	}
	// Switched off, nothing is registered, so nothing can reach the network.
	if d.Config.VulnScan {
		scanner := newScanner(d)
		river.AddWorker(workers, &vulnScanWorker{scanner: scanner, d: d})
		river.AddWorker(workers, &kevWorker{scanner: scanner})
		queues[QueueVulns] = river.QueueConfig{MaxWorkers: 1}
		jobs = append(jobs, periodic(EveryVulnScan, VulnScanArgs{}), periodic(EveryKEVCheck, RefreshKEVArgs{}))
	}
	return river.NewClient(riverpgxv5.New(d.Pool), &river.Config{
		// River reports routine progress at INFO every few seconds; our
		// workers log what matters themselves.
		Logger:       slog.New(minLevel{Handler: d.Log.Handler(), min: slog.LevelWarn}),
		Queues:       queues,
		Workers:      workers,
		PeriodicJobs: jobs,
		// Frequent periodic jobs would fill river_job; keep finished ones briefly.
		// EvaluateAlerts reads them back, so never shorter than it looks.
		CompletedJobRetentionPeriod: max(time.Hour, 2*outageGrace(d.Config.OfflineAfter)),
	})
}

// periodicOpts: a periodic job is never retried (the next period runs it
// again) and at most one is queued per period.
func periodicOpts(every time.Duration) river.InsertOpts {
	return river.InsertOpts{MaxAttempts: 1, UniqueOpts: river.UniqueOpts{ByPeriod: every}}
}

// --- site checks --------------------------------------------------------------

// EnqueueChecksArgs claims due checks and queues one CheckSite job for each.
type EnqueueChecksArgs struct{}

func (EnqueueChecksArgs) Kind() string                 { return "enqueue_checks" }
func (EnqueueChecksArgs) InsertOpts() river.InsertOpts { return periodicOpts(EveryEnqueueChecks) }

type enqueueChecksWorker struct {
	river.WorkerDefaults[EnqueueChecksArgs]
	d Deps
}

func (w *enqueueChecksWorker) Work(ctx context.Context, _ *river.Job[EnqueueChecksArgs]) error {
	client, err := river.ClientFromContextSafely[pgx.Tx](ctx)
	if err != nil {
		return err
	}
	_, err = EnqueueDueChecks(ctx, w.d.Pool, client)
	return err
}

// EnqueueDueChecks claims due checks and queues a CheckSite job for each, in
// one transaction: a check is never claimed without its job being queued.
// It returns how many were queued.
func EnqueueDueChecks(ctx context.Context, pool *pgxpool.Pool, client *river.Client[pgx.Tx]) (int, error) {
	queued := 0
	err := db.InTx(ctx, pool, func(q *db.Queries, tx pgx.Tx) error {
		ids, err := q.ClaimDueChecks(ctx, checksPerClaim)
		if err != nil || len(ids) == 0 {
			return err
		}
		params := make([]river.InsertManyParams, len(ids))
		for i, id := range ids {
			params[i] = river.InsertManyParams{Args: CheckSiteArgs{CheckID: id}}
		}
		if _, err := client.InsertManyTx(ctx, tx, params); err != nil {
			return err
		}
		queued = len(ids)
		return nil
	})
	return queued, err
}

// CheckSiteArgs probes one site once.
type CheckSiteArgs struct {
	CheckID uuid.UUID `json:"check_id"`
}

func (CheckSiteArgs) Kind() string { return "check_site" }
func (CheckSiteArgs) InsertOpts() river.InsertOpts {
	return river.InsertOpts{Queue: QueueChecks, MaxAttempts: 1}
}

type checkSiteWorker struct {
	river.WorkerDefaults[CheckSiteArgs]
	d Deps
}

func (w *checkSiteWorker) Work(ctx context.Context, job *river.Job[CheckSiteArgs]) error {
	return RunCheck(ctx, w.d.Pool, w.d.Probes, w.d.Config.CheckFailuresToDown, job.Args.CheckID, w.d.Now().UTC())
}

// --- alerts -------------------------------------------------------------------

// EvaluateAlertsArgs reconciles alerts with the current state.
type EvaluateAlertsArgs struct{}

func (EvaluateAlertsArgs) Kind() string                 { return "evaluate_alerts" }
func (EvaluateAlertsArgs) InsertOpts() river.InsertOpts { return periodicOpts(EveryEvaluate) }

type evaluateAlertsWorker struct {
	river.WorkerDefaults[EvaluateAlertsArgs]
	d Deps
}

// Thresholds returns the alert thresholds from the configuration.
func Thresholds(c config.Config) alerts.Thresholds {
	return alerts.Thresholds{
		OfflineAfter: c.OfflineAfter, CertWarnDays: c.CertWarnDays, DomainWarnDays: c.DomainWarnDays,
		SecurityUpdateWarnDays: c.SecurityUpdateWarnDays, RebootWarnDays: c.RebootWarnDays,
		VulnScan:    c.VulnScan,
		DiskWarnPct: c.DiskWarnPct, DiskCritPct: c.DiskCritPct,
	}
}

func (w *evaluateAlertsWorker) Work(ctx context.Context, _ *river.Job[EvaluateAlertsArgs]) error {
	client, err := river.ClientFromContextSafely[pgx.Tx](ctx)
	if err != nil {
		return err
	}
	counts, err := EvaluateAlerts(ctx, w.d.Pool, client, w.d.Config, w.d.Now().UTC())
	if err == nil && counts != (alerts.Counts{}) {
		w.d.Log.Info("alerts evaluated", "opened", counts.Opened, "resolved", counts.Resolved, "escalated", counts.Escalated)
	}
	return err
}

// DeliverNotificationsArgs sends due notifications from the outbox.
type DeliverNotificationsArgs struct{}

func (DeliverNotificationsArgs) Kind() string                 { return "deliver_notifications" }
func (DeliverNotificationsArgs) InsertOpts() river.InsertOpts { return periodicOpts(EveryDeliver) }

type deliverNotificationsWorker struct {
	river.WorkerDefaults[DeliverNotificationsArgs]
	d Deps
}

func (w *deliverNotificationsWorker) Work(ctx context.Context, _ *river.Job[DeliverNotificationsArgs]) error {
	_, err := alerts.Deliver(ctx, w.d.Pool, w.d.Sender, w.d.Config.AlertLanguage, w.d.Now().UTC(), notificationsBatch, w.d.Log)
	return err
}

// --- rollups ------------------------------------------------------------------

// RollupArgs rolls closed heartbeat buckets up into metrics_5m and metrics_1h.
type RollupArgs struct{}

func (RollupArgs) Kind() string                 { return "rollup_metrics" }
func (RollupArgs) InsertOpts() river.InsertOpts { return periodicOpts(EveryRollup) }

type rollupWorker struct {
	river.WorkerDefaults[RollupArgs]
	d Deps
}

func (w *rollupWorker) Timeout(*river.Job[RollupArgs]) time.Duration { return 10 * time.Minute }

func (w *rollupWorker) Work(ctx context.Context, _ *river.Job[RollupArgs]) error {
	_, err := RunRollups(ctx, w.d.Pool, w.d.Now().UTC())
	return err
}

// --- retention ----------------------------------------------------------------

// RetentionArgs drops data past its retention period.
type RetentionArgs struct{}

func (RetentionArgs) Kind() string                 { return "retention" }
func (RetentionArgs) InsertOpts() river.InsertOpts { return periodicOpts(EveryRetention) }

type retentionWorker struct {
	river.WorkerDefaults[RetentionArgs]
	d Deps
}

func (w *retentionWorker) Timeout(*river.Job[RetentionArgs]) time.Duration { return 30 * time.Minute }

func (w *retentionWorker) Work(ctx context.Context, _ *river.Job[RetentionArgs]) error {
	deleted, err := RunRetention(ctx, w.d.Pool, w.d.Config, w.d.Now().UTC())
	if err == nil {
		w.d.Log.Info("retention done", "deleted", deleted)
	}
	return err
}

// minLevel drops records below min.
type minLevel struct {
	slog.Handler
	min slog.Level
}

func (h minLevel) Enabled(ctx context.Context, l slog.Level) bool {
	return l >= h.min && h.Handler.Enabled(ctx, l)
}

func (h minLevel) WithAttrs(a []slog.Attr) slog.Handler {
	return minLevel{Handler: h.Handler.WithAttrs(a), min: h.min}
}

func (h minLevel) WithGroup(name string) slog.Handler {
	return minLevel{Handler: h.Handler.WithGroup(name), min: h.min}
}
