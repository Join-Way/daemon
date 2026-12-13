package jobs

import (
	"fmt"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/join-way/daemon/server/internal/db"
)

var t0 = time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)

// beat inserts one raw heartbeat.
func (e *tenv) beat(agent uuid.UUID, at time.Time, load float64, memTotal, memAvail, diskTotal, diskFree int64) {
	e.t.Helper()
	if err := e.q.InsertHeartbeat(e.ctx, db.InsertHeartbeatParams{
		AgentID: agent, ReceivedAt: at, UptimeSeconds: 100, Load1: load, CpuCount: 2,
		MemTotalBytes: memTotal, MemAvailableBytes: memAvail, DiskTotalBytes: diskTotal, DiskFreeBytes: diskFree,
	}); err != nil {
		e.t.Fatal(err)
	}
}

func (e *tenv) rollups(now time.Time) map[string]int64 {
	e.t.Helper()
	n, err := RunRollups(e.ctx, e.pool, now)
	if err != nil {
		e.t.Fatal(err)
	}
	return n
}

// rollupRow is one bucket as the test compares it.
type rollupRow struct {
	Bucket           time.Time
	Count            int32
	LoadAvg, LoadMax float64
	MemAvg, MemMax   *float64
	DiskAvg, DiskMax *float64
	DiskFreeMin      *int64
}

func (e *tenv) rows(table string, agent uuid.UUID) []rollupRow {
	e.t.Helper()
	// table is one of two constants in this file, never user input.
	rs, err := e.pool.Query(e.ctx, `SELECT bucket, sample_count, load1_avg, load1_max, mem_used_pct_avg, mem_used_pct_max,
		disk_used_pct_avg, disk_used_pct_max, disk_free_min_bytes FROM `+table+` WHERE agent_id = $1 ORDER BY bucket`, agent)
	if err != nil {
		e.t.Fatal(err)
	}
	defer rs.Close()
	var out []rollupRow
	for rs.Next() {
		var r rollupRow
		if err := rs.Scan(&r.Bucket, &r.Count, &r.LoadAvg, &r.LoadMax, &r.MemAvg, &r.MemMax, &r.DiskAvg, &r.DiskMax, &r.DiskFreeMin); err != nil {
			e.t.Fatal(err)
		}
		r.Bucket = r.Bucket.UTC()
		out = append(out, r)
	}
	if err := rs.Err(); err != nil {
		e.t.Fatal(err)
	}
	return out
}

func f(v float64) *float64 { return &v }
func i(v int64) *int64     { return &v }

func eqF(a, b *float64) bool {
	if a == nil || b == nil {
		return a == b
	}
	d := *a - *b
	return d < 1e-9 && d > -1e-9
}

func eqI(a, b *int64) bool {
	if a == nil || b == nil {
		return a == b
	}
	return *a == *b
}

func assertRows(t *testing.T, got, want []rollupRow) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("got %d buckets, want %d: %+v", len(got), len(want), got)
	}
	for k := range want {
		g, w := got[k], want[k]
		if !g.Bucket.Equal(w.Bucket) || g.Count != w.Count || !eqF(&g.LoadAvg, &w.LoadAvg) || !eqF(&g.LoadMax, &w.LoadMax) ||
			!eqF(g.MemAvg, w.MemAvg) || !eqF(g.MemMax, w.MemMax) || !eqF(g.DiskAvg, w.DiskAvg) || !eqF(g.DiskMax, w.DiskMax) ||
			!eqI(g.DiskFreeMin, w.DiskFreeMin) {
			t.Errorf("bucket %d:\n got %s\nwant %s", k, show(g), show(w))
		}
	}
}

func show(r rollupRow) string {
	p := func(v *float64) string {
		if v == nil {
			return "NULL"
		}
		return fmt.Sprint(*v)
	}
	q := "NULL"
	if r.DiskFreeMin != nil {
		q = fmt.Sprint(*r.DiskFreeMin)
	}
	return fmt.Sprintf("%s n=%d load=%v/%v mem=%s/%s disk=%s/%s free_min=%s", r.Bucket.Format(time.RFC3339), r.Count,
		r.LoadAvg, r.LoadMax, p(r.MemAvg), p(r.MemMax), p(r.DiskAvg), p(r.DiskMax), q)
}

// seed writes fixed samples: two closed 5-minute buckets for agent a (the
// second one without readable memory or disk) and one for agent b.
func seed(e *tenv) (a, b uuid.UUID) {
	a, b = e.addAgent("alpha", nil), e.addAgent("bravo", nil)
	// 10:00 bucket: mem used 50/75/25 %, disk used 60/70/50 %.
	e.beat(a, t0, 1, 1000, 500, 100, 40)
	e.beat(a, t0.Add(time.Minute), 2, 1000, 250, 100, 30)
	e.beat(a, t0.Add(4*time.Minute+59*time.Second), 3, 1000, 750, 100, 50)
	// 10:05 bucket: the agent could read neither memory nor disk.
	e.beat(a, t0.Add(5*time.Minute), 4, 0, 0, 0, 0)
	e.beat(b, t0.Add(2*time.Minute), 0.5, 2000, 1000, 1000, 100)
	return a, b
}

func TestRollupsExactValues(t *testing.T) {
	e := newTEnv(t)
	a, b := seed(e)

	e.rollups(t0.Add(20*time.Minute + 30*time.Second))
	assertRows(t, e.rows("metrics_5m", a), []rollupRow{
		{t0, 3, 2, 3, f(50), f(75), f(60), f(70), i(30)},
		{t0.Add(5 * time.Minute), 1, 4, 4, nil, nil, nil, nil, nil},
	})
	assertRows(t, e.rows("metrics_5m", b), []rollupRow{
		{t0, 1, 0.5, 0.5, f(50), f(50), f(90), f(90), i(100)},
	})
	// The 10:00 hour is still open at 10:20.
	if got := e.rows("metrics_1h", a); len(got) != 0 {
		t.Fatalf("open hour rolled up: %+v", got)
	}

	e.rollups(t0.Add(time.Hour + 90*time.Second))
	assertRows(t, e.rows("metrics_1h", a), []rollupRow{
		{t0, 4, 2.5, 4, f(50), f(75), f(60), f(70), i(30)},
	})
}

func TestRollupsSkipOpenBuckets(t *testing.T) {
	e := newTEnv(t)
	a := e.addAgent("alpha", nil)
	e.beat(a, t0.Add(16*time.Minute), 1, 1000, 500, 100, 50)

	// 10:15-10:20 ended at 10:20, but the grace minute is not over at 10:20:30.
	e.rollups(t0.Add(20*time.Minute + 30*time.Second))
	if got := e.rows("metrics_5m", a); len(got) != 0 {
		t.Fatalf("bucket rolled up before its grace period ended: %+v", got)
	}
	e.rollups(t0.Add(21*time.Minute + time.Second))
	if got := e.rows("metrics_5m", a); len(got) != 1 || !got[0].Bucket.Equal(t0.Add(15*time.Minute)) {
		t.Fatalf("closed bucket not rolled up: %+v", got)
	}
}

func TestRollupsRerunChangesNothing(t *testing.T) {
	e := newTEnv(t)
	a, _ := seed(e)
	now := t0.Add(2 * time.Hour)
	e.rollups(now)
	five, hour := e.rows("metrics_5m", a), e.rows("metrics_1h", a)

	e.rollups(now)
	e.rollups(now.Add(time.Minute))
	assertRows(t, e.rows("metrics_5m", a), five)
	assertRows(t, e.rows("metrics_1h", a), hour)
}

func TestRollupsCatchUpFromWatermark(t *testing.T) {
	e := newTEnv(t)
	a, _ := seed(e)
	e.rollups(t0.Add(20*time.Minute + 30*time.Second))

	// The server was down for a day; the heartbeats meanwhile still roll up.
	later := t0.Add(24 * time.Hour)
	e.beat(a, later, 7, 1000, 100, 100, 10)
	e.rollups(later.Add(2 * time.Hour))

	got := e.rows("metrics_5m", a)
	if last := got[len(got)-1]; !last.Bucket.Equal(later) || last.LoadAvg != 7 {
		t.Fatalf("catch-up missed the later bucket: %+v", got)
	}
	hours := e.rows("metrics_1h", a)
	if len(hours) != 2 || !hours[1].Bucket.Equal(later) {
		t.Fatalf("hourly catch-up: %+v", hours)
	}
}

func TestRollupsWithoutHeartbeats(t *testing.T) {
	e := newTEnv(t)
	if n := e.rollups(t0); len(n) != 0 {
		t.Fatalf("wrote %v with no heartbeats", n)
	}
}
