package jobs

import (
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/riverqueue/river"
	"github.com/riverqueue/river/rivertype"

	"github.com/join-way/daemon/server/internal/alerts"
)

// With testConfig a host is offline after 90 s, so new outage alerts wait for
// 105 s of unbroken evaluations.

func (e *tenv) client() *river.Client[pgx.Tx] {
	e.t.Helper()
	c, err := NewClient(Deps{Pool: e.pool, Config: testConfig(), Probes: e.fake.probes(), Log: quiet})
	if err != nil {
		e.t.Fatal(err)
	}
	return c
}

// evaluated records a successful evaluation job at the given time, as River does.
func (e *tenv) evaluated(at time.Time) {
	e.exec(`INSERT INTO river_job (kind, state, args, max_attempts, attempt, finalized_at)
		VALUES ($1, 'completed', '{}', 1, 1, $2)`, EvaluateAlertsArgs{}.Kind(), at)
}

// evaluateJob evaluates as the worker does, with a new client each time: a
// restarted server has nothing but the database.
func (e *tenv) evaluateJob(at time.Time) alerts.Counts {
	e.t.Helper()
	c, err := EvaluateAlerts(e.ctx, e.pool, e.client(), testConfig(), at)
	if err != nil {
		e.t.Fatal(err)
	}
	e.evaluated(at)
	return c
}

// run evaluates every 15 s from start to end inclusive and returns the offsets
// from start at which alerts were opened.
func (e *tenv) run(start time.Time, d time.Duration) (opened []time.Duration) {
	e.t.Helper()
	for off := time.Duration(0); off <= d; off += EveryEvaluate {
		for range e.evaluateJob(start.Add(off)).Opened {
			opened = append(opened, off)
		}
	}
	return opened
}

func (e *tenv) seen(hostname string, at time.Time) {
	e.exec("UPDATE agents SET last_seen_at = $2 WHERE hostname = $1", hostname, at)
}

var downtimeStart = time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)

func TestNoOfflineAlertAfterDowntime(t *testing.T) {
	for name, history := range map[string]bool{"first start": false, "server was down or asleep": true} {
		t.Run(name, func(t *testing.T) {
			e := newTEnv(t)
			asleep := downtimeStart.Add(-time.Hour)
			if history {
				for i := range 10 {
					e.evaluated(asleep.Add(-time.Duration(i) * EveryEvaluate))
				}
			}
			e.addAgent("web-1", &asleep)
			if opened := e.run(downtimeStart, 30*time.Second); len(opened) != 0 {
				t.Fatalf("opened before the agent could report: %v", opened)
			}
			for off := 45 * time.Second; off <= 5*time.Minute; off += EveryEvaluate {
				e.seen("web-1", downtimeStart.Add(off))
				if c := e.evaluateJob(downtimeStart.Add(off)); c != (alerts.Counts{}) {
					t.Fatalf("at %v: %+v", off, c)
				}
			}
		})
	}
}

func TestRealOutageIsAnnouncedAfterTheGrace(t *testing.T) {
	e := newTEnv(t)
	gone := downtimeStart.Add(-time.Hour)
	e.addAgent("web-1", &gone)
	opened := e.run(downtimeStart, 5*time.Minute)
	if len(opened) != 1 || opened[0] != 105*time.Second {
		t.Fatalf("opened at %v", opened)
	}
}

func TestOpenOfflineAlertSurvivesTheGap(t *testing.T) {
	e := newTEnv(t)
	gone := downtimeStart.Add(-2 * time.Hour)
	e.addAgent("web-1", &gone)
	e.run(downtimeStart.Add(-time.Hour), 5*time.Minute)

	if opened := e.run(downtimeStart, 5*time.Minute); len(opened) != 0 {
		t.Fatalf("opened again: %v", opened)
	}
	if got := strings.Join(e.events(), ","); got != "opened" {
		t.Fatalf("neither resolved nor repeated: %s", got)
	}
	back := downtimeStart.Add(6 * time.Minute)
	e.seen("web-1", back)
	if c := e.evaluateJob(back); c.Resolved != 1 {
		t.Fatalf("%+v", c)
	}
}

func TestRestartLoopDoesNotPostponeAlerts(t *testing.T) {
	e := newTEnv(t)
	e.addAgent("web-1", &downtimeStart)
	// The server restarts after every evaluation, 40 s apart.
	var opened []time.Duration
	for off := time.Duration(0); off <= 5*time.Minute; off += 40 * time.Second {
		if e.evaluateJob(downtimeStart.Add(off)).Opened > 0 {
			opened = append(opened, off)
		}
	}
	if len(opened) != 1 || opened[0] != 2*time.Minute {
		t.Fatalf("opened at %v", opened)
	}
}

func TestClockSteppedBackHoldsOfflineAlerts(t *testing.T) {
	e := newTEnv(t)
	for i := range 20 {
		e.evaluated(downtimeStart.Add(time.Hour + time.Duration(i)*EveryEvaluate))
	}
	gone := downtimeStart.Add(-time.Hour)
	e.addAgent("web-1", &gone)
	opened := e.run(downtimeStart, 3*time.Minute)
	if len(opened) != 1 || opened[0] != 105*time.Second {
		t.Fatalf("opened at %v", opened)
	}
}

func TestSiteDownWaitsForTheGraceOtherAlertsDoNot(t *testing.T) {
	e := newTEnv(t)
	id := e.addCheck("https://shop.example.com/")
	e.exec("UPDATE checks SET status = 'down', cert_expires_at = $2 WHERE id = $1", id, downtimeStart.Add(48*time.Hour))
	opened := e.run(downtimeStart, 3*time.Minute)
	if len(opened) != 2 || opened[0] != 0 || opened[1] != 105*time.Second {
		t.Fatalf("certificate at once, site after the grace: %v", opened)
	}
}

// The history EvaluateAlerts reads is what a running River client writes.
func TestRunningClientRecordsEvaluations(t *testing.T) {
	e := newTEnv(t)
	c := e.client()
	if err := c.Start(e.ctx); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Stop(e.ctx) })
	deadline := time.Now().Add(30 * time.Second)
	for {
		res, err := c.JobList(e.ctx, river.NewJobListParams().
			Kinds(EvaluateAlertsArgs{}.Kind()).States(rivertype.JobStateCompleted))
		if err != nil {
			t.Fatal(err)
		}
		if len(res.Jobs) > 0 && res.Jobs[0].FinalizedAt != nil {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("no completed evaluation")
		}
		time.Sleep(100 * time.Millisecond)
	}
}
