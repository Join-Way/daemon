package api

// RPM module streams (ADR-0006): a fix in another stream cannot be installed
// with "dnf upgrade", so it is not offered as one.

import (
	"slices"
	"testing"

	"github.com/join-way/daemon/server/internal/alerts"
)

func almaRecord(id, pkg, installed, fixed, cve string) fakeRecord {
	return fakeRecord{
		id: id, ecosystem: "AlmaLinux:9", pkg: pkg, versions: []string{installed},
		cves: []string{cve}, fixed: fixed, severity: cvssHigh,
	}
}

func (e *scanEnv) alma(name string, packages ...any) string {
	e.t.Helper()
	id, token := e.register(name)
	h := withHostname(name)
	h["os_id"], h["os_version_id"] = "almalinux", "9.5"
	if status := e.heartbeat(token, map[string]any{"host": h, "packages": packages}); status != 204 {
		e.t.Fatalf("heartbeat: %d", status)
	}
	return id
}

func TestFixInAnotherModuleStreamIsNotAFix(t *testing.T) {
	const (
		node24 = "1:24.14.1-1.module_el9.6.0+1+aaa"
		npm24  = "1:11.6.0-1.24.14.1.1.module_el9.6.0+1+aaa"
		node16 = "1:16.20.2-3.el9"
		php82  = "8.2.28-1.module_el9.6.0+2+bbb"
	)
	e := newScanEnv(t,
		almaRecord("ALSA-2026:1", "openssl", "0", "1", "CVE-2026-0001"), // the release is covered
		// Fixed only in the next major stream.
		almaRecord("ALSA-2026:26", "nodejs", node24, "1:26.12.1-1.module_el9.7.0+3+ccc", "CVE-2026-0026"),
		almaRecord("ALSA-2026:26", "npm", npm24, "1:12.0.0-1.26.12.1.1.module_el9.7.0+3+ccc", "CVE-2026-0026"),
		// Fixed in the installed stream.
		almaRecord("ALSA-2026:24", "nodejs", node24, "1:24.18.0-1.module_el9.7.0+4+ddd", "CVE-2026-0024"),
		// The non-modular Node 16 of the base system, "fixed" in the 18 module.
		almaRecord("ALSA-2023:18", "nodejs", node16, "1:18.12.1-1.module_el9.1.0+5+eee", "CVE-2023-0018"),
		// PHP streams are major.minor.
		almaRecord("ALSA-2026:83", "php", php82, "8.3.26-1.module_el9.6.0+6+fff", "CVE-2026-0083"),
	)
	// Each CVE of the other stream is exploited: it must not alert.
	e.sources.kev = []string{"CVE-2026-0026", "CVE-2023-0018", "CVE-2026-0083"}
	e.refreshKEV(true)
	modern := e.alma("node24", pkg("nodejs", node24), pkg("npm", npm24, "nodejs", "24.14.1-1.module_el9.6.0+1+aaa"), pkg("php", php82))
	// The same cached record, another installed stream: the answer is per host.
	old := e.alma("node16", pkg("nodejs", node16))
	e.scan(2)

	fixes := func(id string) map[string]any {
		out := map[string]any{}
		_, list := e.findings(id, "")
		for _, v := range list {
			out[v["id"].(string)] = v["fixed_version"]
		}
		return out
	}
	got := fixes(modern)
	if len(got) != 3 || got["ALSA-2026:26"] != nil || got["ALSA-2026:83"] != nil || got["ALSA-2026:24"] == nil {
		t.Errorf("node 24 and php 8.2: %v", got)
	}
	// Still listed: Node 16 is affected.
	if got = fixes(old); len(got) != 1 || got["ALSA-2023:18"] != nil {
		t.Errorf("node 16: %v", got)
	}
	checkCounts(t, e.vulnerabilities(modern)["summary"].(map[string]any), 3, 0, 3, 2, 1, 0)
	if c := e.alerts(scanThresholds()); c != (alerts.Counts{}) {
		t.Errorf("alerts for fixes dnf cannot install: %+v", c)
	}
	body := e.vulnerabilities(old)
	p := body["packages"].([]any)[0].(map[string]any)
	if p["fix_command"] != nil || p["fixable"] != float64(0) {
		t.Errorf("node 16 package: %v", p)
	}
	if _, list := e.findings(old, "?filter=fixable"); len(list) != 0 {
		t.Errorf("fixable: %v", ids(list))
	}
	if names := packageNames(e.vulnerabilities(modern)); !slices.Contains(names, "nodejs") {
		t.Errorf("packages: %v", names)
	}
}
