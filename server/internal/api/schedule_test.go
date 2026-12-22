package api

import (
	"testing"

	"github.com/join-way/daemon/server/internal/vulnscan"
)

// An agent can change its inventory on every heartbeat. That must neither skip
// the wait after a failure nor keep the scanner busy.
func TestInventoryChangesDoNotOccupyTheScanner(t *testing.T) {
	e := newScanEnv(t, debianRecords()...)
	_, token := e.debian("web-1")
	n := 0
	change := func() {
		t.Helper()
		n++
		body := map[string]any{"host": debianHost("web-1", kernelRelease, "12"), "packages": debianPackages[:1+n%len(debianPackages)]}
		if status := e.heartbeat(token, body); status != 204 {
			t.Fatalf("heartbeat: %d", status)
		}
	}
	e.scan(1)
	change()
	e.scan(0)
	e.clock = e.clock.Add(vulnscan.MinInterval)
	e.scan(1)

	e.sources.failBatch = true
	change()
	e.clock = e.clock.Add(vulnscan.MinInterval)
	e.scan(1)
	change()
	e.clock = e.clock.Add(vulnscan.MinInterval)
	e.scan(0) // the first retry is after FirstRetry, whatever was reported
	e.clock = e.clock.Add(vulnscan.FirstRetry)
	e.scan(1)
}
