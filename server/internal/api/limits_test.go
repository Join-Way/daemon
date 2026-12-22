package api

// A host is not trusted with the scanner (ADR-0006): what it reports is capped,
// and a scan that takes the process down is not started again at once.

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/join-way/daemon/server/internal/vulns"
	"github.com/join-way/daemon/server/internal/vulnscan"
)

type panicking struct{}

func (panicking) RoundTrip(*http.Request) (*http.Response, error) { panic("out of memory") }

func TestAttemptIsCountedBeforeTheScan(t *testing.T) {
	e := newScanEnv(t, debianRecords()...)
	id, _ := e.debian("web-1")
	crash := func() {
		t.Helper()
		broken := vulnscan.Scanner{
			Pool: e.pool, Log: e.scanner.Log, Now: e.scanner.Now,
			OSV: vulns.NewOSVClient(e.sources.url, &http.Client{Transport: panicking{}}),
		}
		defer func() {
			if recover() == nil {
				t.Fatal("the scan did not crash")
			}
		}()
		_, _ = broken.RunDue(context.Background())
	}
	crash()
	e.scan(0) // after the restart, the same host is not picked at once
	e.clock = e.clock.Add(vulnscan.FirstRetry)
	crash()
	if body := e.vulnerabilities(id); body["status"] != "error" || !strings.Contains(body["error"].(string), "did not finish") {
		t.Errorf("after two crashes: %v", body)
	}
	e.clock = e.clock.Add(2 * vulnscan.FirstRetry)
	e.scan(1)
	if body := e.vulnerabilities(id); body["status"] != "ok" || body["error"] != nil {
		t.Errorf("after a scan that finished: %v", body)
	}
}

func TestTooManyPackagesIsAnError(t *testing.T) {
	e := newScanEnv(t, debianRecords()...)
	id, token := e.register("liar")
	packages := make([]any, 20001)
	for i := range packages {
		packages[i] = pkg(fmt.Sprintf("p%d", i), "1")
	}
	if status := e.heartbeat(token, map[string]any{"host": debianHost("liar", "none", "12"), "packages": packages}); status != 204 {
		t.Fatalf("heartbeat: %d", status)
	}
	e.scan(1)
	if body := e.vulnerabilities(id); body["status"] != "error" || !strings.Contains(body["error"].(string), "more packages") {
		t.Errorf("want error: %v", body["error"])
	}
}
