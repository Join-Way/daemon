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
