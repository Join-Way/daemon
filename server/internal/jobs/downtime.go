package jobs

import (
	"context"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/riverqueue/river"
	"github.com/riverqueue/river/rivertype"

	"github.com/join-way/daemon/server/internal/alerts"
	"github.com/join-way/daemon/server/internal/config"
)

// A server that was stopped or suspended (a laptop asleep, a paused VM), or
// that lost its database, could not hear from agents, so their last_seen_at
// says nothing about them. It shows as a gap between successful evaluations.
// After a gap no new outage is announced until agents had the chance to report.
//
// The history is River's completed evaluate_alerts jobs: it survives restarts,
// so a server that restarts often does not start the wait over each time, and
// it is shared by all replicas. Times read from the database carry no monotonic
// clock reading (which stops during suspend), so differences are wall-clock.

// maxEvaluationGap is the longest pause between evaluations that still counts
// as watching without a break.
const maxEvaluationGap = 3 * EveryEvaluate

// outageGrace is how long the server must have been watching before it
// announces a new outage.
func outageGrace(offlineAfter time.Duration) time.Duration { return offlineAfter + EveryEvaluate }

// watchingSince returns the start of the unbroken run of evaluations that ends
// at now. past is newest first. Times after now (the clock stepped back) are
// ignored.
func watchingSince(past []time.Time, now time.Time) time.Time {
	since := now
	for _, t := range past {
		if t.After(now) {
			continue
		}
		if since.Sub(t) > maxEvaluationGap {
			break
		}
		since = t
	}
	return since
}

// EvaluateAlerts runs one alert evaluation, holding back new outage alerts if
// the server has not been watching long enough.
func EvaluateAlerts(ctx context.Context, pool *pgxpool.Pool, client *river.Client[pgx.Tx], cfg config.Config, now time.Time) (alerts.Counts, error) {
	// The whole history, up to River's page limit: it is a few hundred rows, and
	// entries left in the future by a clock step must not crowd out the others.
	res, err := client.JobList(ctx, river.NewJobListParams().
		Kinds(EvaluateAlertsArgs{}.Kind()).
		States(rivertype.JobStateCompleted).
		OrderBy(river.JobListOrderByFinalizedAt, river.SortOrderDesc).
		First(10000))
	if err != nil {
		return alerts.Counts{}, fmt.Errorf("list past evaluations: %w", err)
	}
	past := make([]time.Time, 0, len(res.Jobs))
	for _, j := range res.Jobs {
		if j.FinalizedAt != nil {
			past = append(past, *j.FinalizedAt)
		}
	}
	holdOutages := now.Sub(watchingSince(past, now)) < outageGrace(cfg.OfflineAfter)
	return alerts.Evaluate(ctx, pool, Thresholds(cfg), now, holdOutages)
}
