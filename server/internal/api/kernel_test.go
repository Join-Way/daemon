package api

// The running kernel (ADR-0006).

import (
	"slices"
	"testing"

	"github.com/join-way/daemon/server/internal/alerts"
	"github.com/join-way/daemon/server/internal/vulnscan"
)

// "apk upgrade" replaces the kernel package: until the reboot no installed
// package has the running version, which must not clear the findings.
func TestAlpineKernelUpgradedButNotRebooted(t *testing.T) {
	rec := func(id, pkg, version, fixed, cve string) fakeRecord {
		return fakeRecord{id: id, ecosystem: "Alpine:v3.20", pkg: pkg, versions: []string{version}, cves: []string{cve}, fixed: fixed, severity: cvssHigh}
	}
	e := newScanEnv(t,
		rec("ALPINE-CVE-2026-0009", "openssl", "0", "1-r0", "CVE-2026-0009"),
		rec("ALPINE-CVE-2026-0001", "linux-lts", "6.6.58-r0", "6.6.60-r0", "CVE-2026-0001"),
	)
	e.sources.kev = []string{"CVE-2026-0001"}
	e.refreshKEV(true)
	id, token := e.register("alpine")
	h := withHostname("alpine")
	h["os_id"], h["os_version_id"], h["kernel"] = "alpine", "3.20.3", "6.6.58-0-lts"
	beat := func(version string) {
		t.Helper()
		body := map[string]any{"host": h, "packages": []any{pkg("linux-lts", version)}}
		if status := e.heartbeat(token, body); status != 204 {
			t.Fatalf("heartbeat: %d", status)
		}
	}
	beat("6.6.58-r0")
	e.scan(1)
	if c := e.alerts(scanThresholds()); c.Opened != 1 {
		t.Fatalf("alerts: %+v", c)
	}

	beat("6.6.60-r0")
	e.clock = e.clock.Add(vulnscan.Rescan)
	e.scan(1)
	body := e.vulnerabilities(id)
	if !slices.Equal(packageNames(body), []string{"linux-lts"}) || body["kernel_checked"] != true {
		t.Fatalf("before the reboot: %v", body)
	}
	p := body["packages"].([]any)[0].(map[string]any)
	if p["installed_version"] != "6.6.58-r0" || p["needs_reboot"] != true {
		t.Errorf("package: %v", p)
	}
	if c := e.alerts(scanThresholds()); c != (alerts.Counts{}) {
		t.Errorf("the alert changed before the reboot: %+v", c)
	}

	h["kernel"] = "6.6.60-0-lts"
	beat("6.6.60-r0")
	e.clock = e.clock.Add(vulnscan.Rescan)
	e.scan(1)
	if c := e.alerts(scanThresholds()); c.Resolved != 1 {
		t.Errorf("after the reboot: %+v", c)
	}
}

func TestUncheckedKernelIsReported(t *testing.T) {
	e := newScanEnv(t, debianRecords()...)
	id, token := e.debian("web-1")
	if body := e.vulnerabilities(id); body["kernel_checked"] != false {
		t.Errorf("before a scan: %v", body["kernel_checked"])
	}
	e.scan(1)
	if body := e.vulnerabilities(id); body["kernel_checked"] != true {
		t.Errorf("with the running kernel installed: %v", body["kernel_checked"])
	}
	// A custom kernel, or a container on its host's kernel.
	e.heartbeat(token, map[string]any{"host": debianHost("web-1", "6.8.0-custom", "12")})
	e.clock = e.clock.Add(vulnscan.Rescan)
	e.scan(1)
	if body := e.vulnerabilities(id); body["status"] != "ok" || body["kernel_checked"] != false {
		t.Errorf("with a kernel no package matches: %v", body["kernel_checked"])
	}
}
