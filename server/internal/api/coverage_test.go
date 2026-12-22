package api

// Releases the data does not cover (ADR-0006): OSV answers them with an empty
// list, which must never read as "no vulnerabilities".

import (
	"strings"
	"testing"

	"github.com/join-way/daemon/server/internal/vulnscan"
)

func (e *scanEnv) hostOn(name, version string) (id, token string) {
	e.t.Helper()
	id, token = e.register(name)
	body := map[string]any{"host": debianHost(name, "6.1.0-9-amd64", version), "packages": debianPackages}
	if status := e.heartbeat(token, body); status != 204 {
		e.t.Fatalf("heartbeat: %d", status)
	}
	return id, token
}

func advisory(id, ecosystem string) fakeRecord {
	return fakeRecord{id: id, ecosystem: ecosystem, pkg: "openssl", versions: []string{"3.0.1-1"}, cves: []string{"CVE-2026-0001"}}
}

func TestReleaseWithoutRecordsIsUnsupported(t *testing.T) {
	// Debian 11 has advisories only; Debian 99 has nothing.
	e := newScanEnv(t, append(debianRecords(), advisory("DLA-1000-1", "Debian:11"))...)
	old, _ := e.hostOn("bullseye", "11")
	future, _ := e.hostOn("future", "99")
	e.scan(2)
	for _, id := range []string{old, future} {
		body := e.vulnerabilities(id)
		if body["status"] != "unsupported" || body["scanned_at"] != nil || len(body["packages"].([]any)) != 0 {
			t.Errorf("want unsupported: %v", body)
		}
	}
	// Releases get added to the data: the host is looked at again.
	e.sources.add(debRecord("DEBIAN-CVE-2026-1100", "openssl", "3.0.1-1", "3.0.1-2", cvssHigh, "CVE-2026-1100"))
	e.sources.mu.Lock()
	added := e.sources.records["DEBIAN-CVE-2026-1100"]
	added.ecosystem = "Debian:11"
	e.sources.records[added.id] = added
	e.sources.mu.Unlock()
	e.clock = e.clock.Add(vulnscan.Rescan)
	e.scan(2)
	if body := e.vulnerabilities(old); body["status"] != "ok" || len(body["packages"].([]any)) != 1 {
		t.Errorf("after the release got records: %v", body)
	}
}

func TestFailedCoverageCheckIsAScanError(t *testing.T) {
	e := newScanEnv(t, debianRecords()...)
	e.sources.failBatch = true
	id, _ := e.debian("web-1")
	e.scan(1)
	if body := e.vulnerabilities(id); body["status"] != "error" {
		t.Errorf("want error: %v", body)
	}
}

// A release can lose its records (Debian drops them when regular support
// ends). A short gap may be a fault of the source, so the findings stay for a
// few days.
func TestReleaseThatStopsBeingCovered(t *testing.T) {
	e := newScanEnv(t, debianRecords()...)
	id, _ := e.debian("web-1")
	e.scan(1)

	e.sources.mu.Lock()
	for rid, r := range e.sources.records {
		if r.ecosystem == "Debian:12" {
			delete(e.sources.records, rid)
		}
	}
	e.sources.mu.Unlock()
	e.clock = e.clock.Add(vulnscan.CoverageTTL)
	e.scan(1)
	body := e.vulnerabilities(id)
	if body["status"] != "error" || !strings.Contains(body["error"].(string), "no longer") || len(body["packages"].([]any)) == 0 {
		t.Fatalf("within the grace period: %v", body)
	}
	e.clock = e.clock.Add(vulnscan.CoverageGrace)
	e.scan(1)
	body = e.vulnerabilities(id)
	if body["status"] != "unsupported" || len(body["packages"].([]any)) != 0 || e.count("SELECT count(*) FROM agent_vulnerabilities") != 0 {
		t.Errorf("after the grace period: %v", body)
	}
}
