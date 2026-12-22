package ports

import (
	"testing"
	"time"

	"github.com/join-way/daemon/server/internal/db"
)

func tcp(port int32) Key { return Key{"tcp", "0.0.0.0", port} }

func TestCapForgetsClosedUnacceptedPortsFirst(t *testing.T) {
	at := func(h int) *time.Time { v := time.Date(2026, 12, 22, h, 0, 0, 0, time.UTC); return &v }
	var rows []db.ListeningPort
	add := func(port int32, closed, accepted *time.Time) {
		rows = append(rows, db.ListeningPort{Protocol: "tcp", Address: "0.0.0.0", Port: port, ClosedAt: closed, AcceptedAt: accepted})
	}
	add(1, at(1), at(1)) // accepted, closed longest
	add(2, at(3), nil)
	add(3, at(2), nil)
	add(4, nil, nil) // open, closed by this report
	for p := int32(100); len(rows) < MaxRows; p++ {
		add(p, at(10), at(1))
	}

	c := plan(rows, []Key{tcp(60000), tcp(60001)}, false)
	if len(c.open) != 2 || c.dropped || len(c.shut) != 1 || len(c.forget) != 2 || c.forget[0] != tcp(3) || c.forget[1] != tcp(2) {
		t.Errorf("open %v, shut %v, forget %v, dropped %v", c.open, c.shut, c.forget, c.dropped)
	}
}

func TestCapDropsNewPortsWhenNothingCanBeForgotten(t *testing.T) {
	var rows []db.ListeningPort
	reported := make([]Key, 0, MaxRows+1)
	for p := int32(1); p <= MaxRows; p++ {
		rows = append(rows, db.ListeningPort{Protocol: "tcp", Address: "0.0.0.0", Port: p})
	}
	// A truncated report closes nothing, so there is nothing to forget.
	c := plan(rows, append(reported, tcp(60000)), true)
	if len(c.open) != 0 || len(c.forget) != 0 || len(c.shut) != 0 || !c.dropped {
		t.Errorf("open %v, forget %d, shut %d, dropped %v", c.open, len(c.forget), len(c.shut), c.dropped)
	}
}

func TestCanonicalAddress(t *testing.T) {
	for in, want := range map[string]string{"0.0.0.0": "0.0.0.0", "0:0:0:0:0:0:0:0": "::", "::ffff:10.0.0.1": "10.0.0.1"} {
		if got, err := CanonicalAddress(in); err != nil || got != want {
			t.Errorf("%q = %q, %v", in, got, err)
		}
	}
	for _, bad := range []string{"", "web-1", "fe80::1%eth0", "10.0.0.1/8"} {
		if _, err := CanonicalAddress(bad); err == nil {
			t.Errorf("%q was accepted", bad)
		}
	}
}
