package jobs

// New listening port alerts (ADR-0007).

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/join-way/daemon/server/internal/alerts"
	"github.com/join-way/daemon/server/internal/db"
	"github.com/join-way/daemon/server/internal/ports"
)

// portHost is one host whose heartbeats the test drives on its own clock.
type portHost struct {
	*tenv
	id uuid.UUID
}

func newPortHost(e *tenv, name string) portHost {
	return portHost{e, e.addAgent(name, &e.clock)}
}

func on(address string, port int32) ports.Key {
	return ports.Key{Protocol: "tcp", Address: address, Port: port}
}

// report is a heartbeat that carries the list.
func (h portHost) report(list ...ports.Key) {
	h.t.Helper()
	h.seen()
	err := db.InTx(h.ctx, h.pool, func(q *db.Queries, _ pgx.Tx) error {
		return ports.Record(h.ctx, q, h.id, ports.Report{Ports: list}, h.clock)
	})
	if err != nil {
		h.t.Fatal(err)
	}
	h.exec("UPDATE agents SET ports_reported_at = $2 WHERE id = $1", h.id, h.clock)
}

// seen is a heartbeat without a list.
func (h portHost) seen() { h.exec("UPDATE agents SET last_seen_at = $2 WHERE id = $1", h.id, h.clock) }

// after moves the clock, keeps the given hosts online and evaluates.
func (e *tenv) after(d time.Duration, online ...portHost) alerts.Counts {
	e.t.Helper()
	e.clock = e.clock.Add(d)
	for _, h := range online {
		h.seen()
	}
	c, err := alerts.Evaluate(e.ctx, e.pool, Thresholds(testConfig()), e.clock, false)
	if err != nil {
		e.t.Fatal(err)
	}
	return c
}

func (e *tenv) accept(h portHost, k ports.Key) {
	e.t.Helper()
	n, err := e.q.AcceptPort(e.ctx, db.AcceptPortParams{
		AgentID: h.id, Protocol: k.Protocol, Address: k.Address, Port: k.Port, AcceptedAt: &e.clock,
	})
	if err != nil || n != 1 {
		e.t.Fatalf("accept %v: %d %v", k, n, err)
	}
}

// alertedPorts lists the port numbers of each open alert, oldest first.
func (e *tenv) alertedPorts() [][]int {
	e.t.Helper()
	var out [][]int
	for _, a := range e.openAlerts(alerts.KindNewPorts) {
		var d struct {
			Ports []struct {
				Port int `json:"port"`
			} `json:"ports"`
		}
		if err := json.Unmarshal(a.Details, &d); err != nil {
			e.t.Fatal(err)
		}
		var numbers []int
		for _, p := range d.Ports {
			numbers = append(numbers, p.Port)
		}
		out = append(out, numbers)
	}
	return out
}

func wantAlerted(t *testing.T, e *tenv, want string) {
	t.Helper()
	got, _ := json.Marshal(e.alertedPorts())
	if string(got) != want {
		t.Errorf("alerted ports %s, want %s", got, want)
	}
}

var ssh = on("0.0.0.0", 22)

func TestBaselineAndPrivatePortsDoNotAlert(t *testing.T) {
	e := newTEnv(t)
	h := newPortHost(e, "web-1")
	h.report(ssh, on("::", 80))
	e.after(time.Hour, h)
	wantAlerted(t, e, "null")

	h.report(ssh, on("::", 80), on("127.0.0.1", 5432), on("10.0.0.5", 9000), on("100.64.0.3", 9001), on("fd00::1", 9002))
	e.after(time.Hour, h)
	wantAlerted(t, e, "null")
}

func TestNewExposedPortAlertsOnceItStaysOpen(t *testing.T) {
	e := newTEnv(t)
	h := newPortHost(e, "web-1")
	h.report(ssh)
	h.report(ssh, on("0.0.0.0", 4444), on("::", 4444), on("127.0.0.1", 6000))
	if c := e.after(alerts.NewPortDelay-time.Second, h); c.Opened != 0 {
		t.Fatalf("too early: %+v", c)
	}
	if c := e.after(time.Second, h); c.Opened != 1 {
		t.Fatalf("%+v", c)
	}
	wantAlerted(t, e, "[[4444]]") // both addresses are one line, the loopback port none
	a := e.openAlerts(alerts.KindNewPorts)[0]
	if a.Subject != "web-1" || a.Severity != alerts.SeverityWarning {
		t.Errorf("%+v", a)
	}
	if c := e.after(time.Hour, h); c != (alerts.Counts{}) {
		t.Errorf("running again: %+v", c)
	}
}

func TestShortLivedPortDoesNotAlert(t *testing.T) {
	e := newTEnv(t)
	h := newPortHost(e, "web-1")
	h.report(ssh)
	h.report(ssh, on("0.0.0.0", 4444))
	e.after(5*time.Minute, h)
	h.report(ssh)
	e.after(time.Hour, h)
	wantAlerted(t, e, "null")
}

func TestPortsOfOneReportShareAnAlertAndALaterOneGetsItsOwn(t *testing.T) {
	e := newTEnv(t)
	h := newPortHost(e, "web-1")
	h.report(ssh)
	many := []ports.Key{ssh}
	for p := int32(9000); p < 9020; p++ {
		many = append(many, on("0.0.0.0", p))
	}
	h.report(many...)
	if c := e.after(11*time.Minute, h); c.Opened != 1 {
		t.Fatalf("one message for twenty ports, got %+v", c)
	}
	h.report(append(many, on("203.0.113.9", 4444))...)
	if c := e.after(11*time.Minute, h); c.Opened != 1 || c.Resolved != 0 {
		t.Fatalf("the later port is announced: %+v", c)
	}
	got := e.alertedPorts()
	if len(got) != 2 || len(got[0]) != 10 || len(got[1]) != 1 || got[1][0] != 4444 {
		t.Errorf("%v", got)
	}
}

func TestAcceptingAndClosingResolve(t *testing.T) {
	e := newTEnv(t)
	h := newPortHost(e, "web-1")
	h.report(ssh)
	a, b := on("0.0.0.0", 4444), on("0.0.0.0", 5555)
	h.report(ssh, a, b)
	e.after(11*time.Minute, h)

	e.accept(h, a)
	if c := e.after(time.Minute, h); c.Resolved != 0 {
		t.Fatalf("one port is still new: %+v", c)
	}
	wantAlerted(t, e, "[[5555]]")
	h.report(ssh, a)
	if c := e.after(time.Minute, h); c.Resolved != 1 {
		t.Fatalf("closed: %+v", c)
	}

	// The accepted service restarts, or the agent does: quiet.
	h.report(ssh)
	e.after(time.Minute, h)
	h.report(ssh, a)
	if c := e.after(time.Hour, h); c != (alerts.Counts{}) {
		t.Errorf("reopened accepted port: %+v", c)
	}
}

func TestOfflineAndUnreadableHostsAreNotJudged(t *testing.T) {
	e := newTEnv(t)
	h := newPortHost(e, "web-1")
	h.report(ssh)
	a, b := on("0.0.0.0", 4444), on("0.0.0.0", 5555)
	h.report(ssh, a)
	e.after(11*time.Minute, h)
	h.report(ssh, a, b)

	// Silent: the open alert stays, and b does not alert.
	e.after(time.Hour)
	e.accept(h, a)
	e.after(time.Minute)
	wantAlerted(t, e, "[[4444]]")

	// Back, but the ports cannot be read: the same.
	h.seen()
	h.exec("UPDATE agents SET ports_error = 'permission denied' WHERE id = $1", h.id)
	e.after(time.Second, h)
	wantAlerted(t, e, "[[4444]]")

	h.exec("UPDATE agents SET ports_error = NULL WHERE id = $1", h.id)
	e.after(time.Second, h)
	wantAlerted(t, e, "[[5555]]")
}

func TestHostWithoutPortsDoesNotAlert(t *testing.T) {
	e := newTEnv(t)
	h := newPortHost(e, "old-1") // an agent too old to report ports
	if c := e.after(time.Hour, h); c != (alerts.Counts{}) {
		t.Errorf("%+v", c)
	}
}
