package ports

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"time"

	"github.com/google/uuid"

	"github.com/join-way/daemon/server/internal/db"
)

// MaxRows is how many ports, open and closed, are kept per host. A report
// holds at most 2000, so a host whose ports keep changing fills the rest with
// closed ones. Room is then made by forgetting closed ports, those never
// accepted first and the longest closed first; a forgotten port that comes
// back counts as new.
const MaxRows = 4000

// Key is one listening port of a host.
type Key struct {
	Protocol string
	Address  string
	Port     int32
}

// Report is what the agent sent, with addresses in canonical form. With Error
// set the ports are unknown.
type Report struct {
	Ports     []Key
	Truncated bool
	Error     string
}

// CanonicalAddress returns the form an address is stored in.
func CanonicalAddress(s string) (string, error) {
	a, err := netip.ParseAddr(s)
	if err != nil || a.Zone() != "" {
		return "", errors.New("not an IP address")
	}
	return a.Unmap().String(), nil
}

func compareKeys(a, b Key) int {
	return cmp.Or(cmp.Compare(a.Protocol, b.Protocol), cmp.Compare(a.Port, b.Port), cmp.Compare(a.Address, b.Address))
}

// digest identifies a sorted list.
func digest(keys []Key, truncated bool) []byte {
	h := sha256.New()
	_, _ = fmt.Fprintln(h, truncated)
	for _, k := range keys {
		_, _ = fmt.Fprintln(h, k.Protocol, k.Address, k.Port)
	}
	return h.Sum(nil)
}

// changes is what a report does to the stored ports.
type changes struct {
	open, reopen, shut, forget []Key
	// dropped is set when a new port did not fit.
	dropped bool
}

// plan compares a sorted, deduplicated list with the stored rows. A truncated
// list says nothing about the ports that are not in it, so none are closed.
func plan(rows []db.ListeningPort, reported []Key, truncated bool) changes {
	var c changes
	stored := make(map[Key]db.ListeningPort, len(rows))
	for _, r := range rows {
		stored[Key{r.Protocol, r.Address, r.Port}] = r
	}
	listed := make(map[Key]bool, len(reported))
	for _, k := range reported {
		listed[k] = true
		r, known := stored[k]
		switch {
		case !known:
			c.open = append(c.open, k)
		case r.ClosedAt != nil:
			c.reopen = append(c.reopen, k)
		}
	}

	// Closed rows that are not coming back now may be forgotten.
	type closed struct {
		key      Key
		accepted bool
		since    time.Time // zero for a port closed by this report
		now      bool
	}
	var spare []closed
	for _, r := range rows {
		k := Key{r.Protocol, r.Address, r.Port}
		switch {
		case listed[k]:
		case r.ClosedAt != nil:
			spare = append(spare, closed{key: k, accepted: r.AcceptedAt != nil, since: *r.ClosedAt})
		case !truncated:
			c.shut = append(c.shut, k)
			spare = append(spare, closed{key: k, accepted: r.AcceptedAt != nil, now: true})
		}
	}

	excess := len(rows) + len(c.open) - MaxRows
	if excess <= 0 {
		return c
	}
	slices.SortFunc(spare, func(a, b closed) int {
		return cmp.Or(
			boolOrder(a.accepted, b.accepted),
			boolOrder(a.now, b.now),
			a.since.Compare(b.since),
			compareKeys(a.key, b.key),
		)
	})
	for _, s := range spare[:min(excess, len(spare))] {
		c.forget = append(c.forget, s.key)
	}
	if rest := excess - len(c.forget); rest > 0 {
		c.open = c.open[:max(0, len(c.open)-rest)]
		c.dropped = true
	}
	return c
}

// boolOrder sorts false before true.
func boolOrder(a, b bool) int {
	switch {
	case a == b:
		return 0
	case b:
		return -1
	}
	return 1
}

// Record stores one report of a host. It must run in a transaction that holds
// the lock on the agent row. An unchanged report writes nothing. The first
// successful report of a host is its baseline: everything in it is expected.
func Record(ctx context.Context, q *db.Queries, agentID uuid.UUID, r Report, now time.Time) error {
	state, err := q.GetPortsState(ctx, agentID)
	if err != nil {
		return err
	}
	if r.Error != "" {
		if state.PortsError != nil && *state.PortsError == r.Error {
			return nil
		}
		return q.SetPortsError(ctx, db.SetPortsErrorParams{ID: agentID, Error: r.Error})
	}

	reported := slices.Clone(r.Ports)
	slices.SortFunc(reported, compareKeys)
	reported = slices.Compact(reported)
	hash := digest(reported, r.Truncated)
	if state.PortsError == nil && bytes.Equal(hash, state.PortsHash) {
		return nil
	}

	rows, err := q.ListPortRows(ctx, agentID)
	if err != nil {
		return err
	}
	c := plan(rows, reported, r.Truncated)
	if err := apply(ctx, q, agentID, c, state.PortsListedAt == nil, now); err != nil {
		return err
	}
	if c.dropped {
		hash = nil // read the next report again: there may be room by then
	}
	return q.SetPortsListed(ctx, db.SetPortsListedParams{
		ID: agentID, ListedAt: &now, Truncated: r.Truncated || c.dropped, Hash: hash,
	})
}

func apply(ctx context.Context, q *db.Queries, agentID uuid.UUID, c changes, baseline bool, now time.Time) error {
	var failed error
	check := func(_ int, err error) {
		if err != nil && failed == nil {
			failed = err
		}
	}
	if len(c.forget) > 0 {
		args := make([]db.DeletePortsParams, len(c.forget))
		for i, k := range c.forget {
			args[i] = db.DeletePortsParams{AgentID: agentID, Protocol: k.Protocol, Address: k.Address, Port: k.Port}
		}
		q.DeletePorts(ctx, args).Exec(check)
	}
	if len(c.shut) > 0 {
		args := make([]db.ClosePortsParams, len(c.shut))
		for i, k := range c.shut {
			args[i] = db.ClosePortsParams{AgentID: agentID, Protocol: k.Protocol, Address: k.Address, Port: k.Port, ClosedAt: &now}
		}
		q.ClosePorts(ctx, args).Exec(check)
	}
	if len(c.reopen) > 0 {
		args := make([]db.ReopenPortsParams, len(c.reopen))
		for i, k := range c.reopen {
			args[i] = db.ReopenPortsParams{AgentID: agentID, Protocol: k.Protocol, Address: k.Address, Port: k.Port, OpenedAt: now}
		}
		q.ReopenPorts(ctx, args).Exec(check)
	}
	if failed != nil {
		return failed
	}
	if len(c.open) == 0 {
		return nil
	}
	var accepted *time.Time
	if baseline {
		accepted = &now
	}
	args := make([]db.InsertPortsParams, len(c.open))
	for i, k := range c.open {
		args[i] = db.InsertPortsParams{
			AgentID: agentID, Protocol: k.Protocol, Address: k.Address, Port: k.Port,
			FirstSeenAt: now, OpenedAt: now, AcceptedAt: accepted,
		}
	}
	_, err := q.InsertPorts(ctx, args)
	return err
}
