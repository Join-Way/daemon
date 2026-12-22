package jobs

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/join-way/daemon/server/internal/config"
	"github.com/join-way/daemon/server/internal/db"
)

// RetentionBatch is how many rows one DELETE removes. Each batch commits on
// its own, so retention never holds long locks or bloats one transaction.
const RetentionBatch = 10_000

// UnusedVulnRecordDays is how long a cached vulnerability record that no host
// refers to is kept.
const UnusedVulnRecordDays = 90

// ClosedPortDays is how long a port that stopped listening is remembered.
const ClosedPortDays = 90

// RunRetention deletes rows older than their tier's retention period and
// returns how many it deleted per table.
func RunRetention(ctx context.Context, pool *pgxpool.Pool, c config.Config, now time.Time) (map[string]int64, error) {
	q := db.New(pool)
	days := func(n int) time.Time { return now.AddDate(0, 0, -n) }
	steps := []struct {
		table string
		run   func(cutoff time.Time) (int64, error)
		keep  int
	}{
		{"heartbeats", func(cutoff time.Time) (int64, error) {
			return q.DeleteHeartbeatsBefore(ctx, db.DeleteHeartbeatsBeforeParams{Cutoff: cutoff, Batch: RetentionBatch})
		}, c.RetentionRawDays},
		{"check_results", func(cutoff time.Time) (int64, error) {
			return q.DeleteCheckResultsBefore(ctx, db.DeleteCheckResultsBeforeParams{Cutoff: cutoff, Batch: RetentionBatch})
		}, c.RetentionCheckResultsDays},
		{"metrics_5m", func(cutoff time.Time) (int64, error) {
			return q.DeleteMetrics5mBefore(ctx, db.DeleteMetrics5mBeforeParams{Cutoff: cutoff, Batch: RetentionBatch})
		}, c.Retention5mDays},
		{"metrics_1h", func(cutoff time.Time) (int64, error) {
			return q.DeleteMetrics1hBefore(ctx, db.DeleteMetrics1hBeforeParams{Cutoff: cutoff, Batch: RetentionBatch})
		}, c.Retention1hDays},
		{"inventory_events", func(cutoff time.Time) (int64, error) {
			return q.DeleteInventoryEventsBefore(ctx, db.DeleteInventoryEventsBeforeParams{Cutoff: cutoff, Batch: RetentionBatch})
		}, c.RetentionInventoryDays},
		{"vulnerability_records", func(cutoff time.Time) (int64, error) {
			return q.DeleteUnusedVulnRecords(ctx, db.DeleteUnusedVulnRecordsParams{Cutoff: cutoff, Batch: RetentionBatch})
		}, UnusedVulnRecordDays},
		{"listening_ports", func(cutoff time.Time) (int64, error) {
			return q.DeleteClosedPortsBefore(ctx, db.DeleteClosedPortsBeforeParams{Cutoff: cutoff, Batch: RetentionBatch})
		}, ClosedPortDays},
	}
	deleted := map[string]int64{}
	for _, s := range steps {
		cutoff := days(s.keep)
		for {
			n, err := s.run(cutoff)
			if err != nil {
				return deleted, err
			}
			deleted[s.table] += n
			if n < RetentionBatch {
				break
			}
		}
	}
	return deleted, nil
}
