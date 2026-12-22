package api

// Catalog entries that are about something else than the package an advisory
// ships them in (ADR-0006).

import (
	"testing"

	"github.com/join-way/daemon/server/internal/alerts"
)

func TestJQueryInGCCDocsIsNotExploited(t *testing.T) {
	const jquery = "CVE-2020-11023"
	rec := func(id, pkg string, cves ...string) fakeRecord {
		return fakeRecord{
			id: id, ecosystem: "AlmaLinux:9", pkg: pkg, versions: []string{"1-1", "0"},
			cves: cves, fixed: "1-2", severity: cvssHigh,
		}
	}
	e := newScanEnv(t,
		rec("ALSA-2025:1", "openssl", "CVE-2025-0001"),
		rec("ALSA-2025:2", "libstdc++", jquery),
		rec("ALSA-2025:3", "gcc-toolset-13-gcc", jquery),
		// A second catalog entry in the same advisory still counts.
		rec("ALSA-2025:4", "libgomp", jquery, "CVE-2025-0004"),
		rec("ALSA-2025:5", "jquery-ui", jquery),
	)
	id := e.alma("alma", pkg("libstdc++", "1-1", "gcc"), pkg("libgomp", "1-1", "gcc"),
		pkg("gcc-toolset-13-gcc", "1-1"), pkg("jquery-ui", "1-1"))
	e.scan(1)
	// The catalog arriving later must respect the exception too.
	e.sources.kev = []string{jquery, "CVE-2025-0004"}
	e.refreshKEV(true)

	_, list := e.findings(id, "?filter=exploited")
	got := map[any]any{}
	for _, v := range list {
		got[v["id"]] = v["source_name"]
	}
	if len(got) != 2 || got["ALSA-2025:4"] != "gcc" || got["ALSA-2025:5"] != "jquery-ui" {
		t.Errorf("exploited: %v", got)
	}
	checkCounts(t, e.vulnerabilities(id)["summary"].(map[string]any), 4, 0, 4, 2, 4, 2)
	if c := e.alerts(scanThresholds()); c != (alerts.Counts{Opened: 2}) {
		t.Errorf("alerts: %+v", c)
	}
	if n := e.count("SELECT count(*) FROM alerts WHERE details->'cves' ? $1 AND details->>'package' = 'gcc'", jquery); n != 0 {
		t.Error("the gcc alert names the jQuery CVE")
	}
	// The finding itself stays.
	if total, _ := e.findings(id, "?source_name=gcc"); total != 2 {
		t.Errorf("gcc findings: %d", total)
	}
}
