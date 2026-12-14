package jobs

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/join-way/daemon/server/internal/db"
)

// RollupGrace is how long after a bucket ends it is still considered open:
// a heartbeat whose transaction commits late must not miss its bucket.
const RollupGrace = time.Minute

// RollupChunk bounds the raw time range one rollup query reads, so the first
// run over a full week of heartbeats is many short statements, not one long one.
const RollupChunk = 6 * time.Hour

// rollupTier is one rollup table and its queries.
type rollupTier struct {
	name   string
	size   time.Duration
	latest func(ctx context.Context, q *db.Queries) (time.Time, error)
	rollup func(ctx context.Context, q *db.Queries, from, to time.Time) (int64, error)
}

var rollupTiers = []rollupTier{
	{
		name: "metrics_5m", size: 5 * time.Minute,
		latest: func(ctx context.Context, q *db.Queries) (time.Time, error) { return q.LatestMetrics5mBucket(ctx) },
		rollup: func(ctx context.Context, q *db.Queries, from, to time.Time) (int64, error) {
			return q.RollupMetrics5m(ctx, db.RollupMetrics5mParams{FromTime: from, ToTime: to})
		},
	},
	{
		name: "metrics_1h", size: time.Hour,
		latest: func(ctx context.Context, q *db.Queries) (time.Time, error) { return q.LatestMetrics1hBucket(ctx) },
		rollup: func(ctx context.Context, q *db.Queries, from, to time.Time) (int64, error) {
			return q.RollupMetrics1h(ctx, db.RollupMetrics1hParams{FromTime: from, ToTime: to})
		},
	},
}

// RunRollups writes every closed bucket that is not rolled up yet, for each
// tier, and returns how many bucket rows it wrote per table.
//
// A bucket is closed once it ended more than RollupGrace ago. The newest
// bucket already written is the watermark: the run starts at it (rebuilding
// it changes nothing, the queries overwrite) or, on the first run, at the
// oldest heartbeat. So a server that was down catches up on its next run, as
// long as the raw heartbeats are still within their retention.
func RunRollups(ctx context.Context, pool *pgxpool.Pool, now time.Time) (map[string]int64, error) {
	q := db.New(pool)
	written := map[string]int64{}

	oldest, err := q.OldestHeartbeat(ctx)
	if errors.Is(err, pgx.ErrNoRows) {
		return written, nil
	}
	if err != nil {
		return written, err
	}

	for _, t := range rollupTiers {
		end := now.Add(-RollupGrace).Truncate(t.size) // start of the newest open bucket
		from, err := t.latest(ctx, q)
		switch {
		case errors.Is(err, pgx.ErrNoRows):
			from = oldest.Truncate(t.size)
		case err != nil:
			return written, err
		}
		// Raw rows older than the watermark may be gone already; never go
		// further back than the oldest one left.
		if floor := oldest.Truncate(t.size); from.Before(floor) {
			from = floor
		}
		for from.Before(end) {
			to := from.Add(RollupChunk)
			if to.After(end) {
				to = end
			}
			n, err := t.rollup(ctx, q, from, to)
			if err != nil {
				return written, err
			}
			written[t.name] += n
			from = to
		}
	}
	return written, nil
}
