package vulns

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"unicode/utf8"
)

func readVuln(t *testing.T, name string) *Vuln {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", name+".json"))
	if err != nil {
		t.Fatal(err)
	}
	return decodeVuln(t, string(data))
}

func decodeVuln(t *testing.T, doc string) *Vuln {
	t.Helper()
	var v Vuln
	if err := json.Unmarshal([]byte(doc), &v); err != nil {
		t.Fatal(err)
	}
	return &v
}

func show(f Finding) (fixed string, score float64) {
	if f.FixedVersion != nil {
		fixed = *f.FixedVersion
	}
	score = -1
	if f.CVSS != nil {
		score = *f.CVSS
	}
	return fixed, score
}

func TestInterpretRealRecords(t *testing.T) {
	for _, tc := range []struct {
		file, ecosystem, name string
		severity              Severity
		score                 float64 // -1: none
		fixed                 string
		drop                  bool
		cves                  []string
	}{
		// The record lists 14.04 first; only the host's release counts, and
		// Ubuntu's "low" wins over the CVSS score.
		{"UBUNTU-CVE-2023-3446", "Ubuntu:22.04:LTS", "openssl", SeverityLow, 5.3, "3.0.2-0ubuntu1.12", false, []string{"CVE-2023-3446"}},
		{"UBUNTU-CVE-2023-3446", "Ubuntu:20.04:LTS", "openssl", SeverityLow, 5.3, "1.1.1f-1ubuntu2.20", false, []string{"CVE-2023-3446"}},
		{"UBUNTU-CVE-2024-3094", "Ubuntu:22.04:LTS", "xz-utils", SeverityCritical, 10, "5.2.5-2ubuntu1", true, []string{"CVE-2024-3094"}},
		{"DEBIAN-CVE-2023-5363", "Debian:12", "openssl", SeverityHigh, 7.5, "3.0.11-1~deb12u2", false, []string{"CVE-2023-5363"}},
		{"DEBIAN-CVE-2010-4756", "Debian:12", "glibc", SeverityUnknown, -1, "", true, []string{"CVE-2010-4756"}},
		{"ALPINE-CVE-2023-5363", "Alpine:v3.17", "openssl", SeverityHigh, 7.5, "3.0.12-r0", false, []string{"CVE-2023-5363"}},
		{"ALPINE-CVE-2023-5363", "Alpine:v3.18", "openssl", SeverityHigh, 7.5, "3.1.4-r0", false, []string{"CVE-2023-5363"}},
		{"RLSA-2026_104736", "Rocky Linux:9", "python3-libs", SeverityMedium, 5.3, "0:3.9.25-17.el9_9", false, []string{"CVE-2026-116566"}},
		// No CVSS in AlmaLinux records: the rating is in the summary.
		{"ALSA-2026_77396", "AlmaLinux:9", "openssl-libs", SeverityHigh, -1, "1:3.5.8-2.el9_8", false, []string{"CVE-2026-84782"}},
		// A name the record does not list gets no fixed version.
		{"ALSA-2026_77396", "AlmaLinux:9", "glibc", SeverityHigh, -1, "", false, []string{"CVE-2026-84782"}},
	} {
		f := Interpret(readVuln(t, tc.file), tc.ecosystem, Target{Name: tc.name})
		fixed, score := show(f)
		if f.Severity != tc.severity || score != tc.score || fixed != tc.fixed || f.Drop != tc.drop ||
			!reflect.DeepEqual(f.CVEs, tc.cves) || f.Summary == "" {
			t.Errorf("%s %s: severity %s score %v fixed %q drop %v cves %v summary %q",
				tc.file, tc.ecosystem, f.Severity, score, fixed, f.Drop, f.CVEs, f.Summary)
		}
	}
}

func TestFixedVersionWithBranches(t *testing.T) {
	for events, want := range map[string]string{
		`[{"introduced":"0"},{"fixed":"1.2"}]`:                                      "1.2",
		`[{"introduced":"0"},{"fixed":"1.2"},{"introduced":"2.0"},{"fixed":"2.3"}]`: "2.3",
		`[{"introduced":"0"},{"fixed":"1.2"},{"introduced":"2.0"}]`:                 "",
		`[{"introduced":"0"},{"last_affected":"1.2"}]`:                              "",
		`[{"introduced":"0"}]`:                                                      "",
	} {
		v := decodeVuln(t, `{"id":"X","affected":[{"package":{"ecosystem":"Debian:12","name":"a"},
			"ranges":[{"type":"ECOSYSTEM","events":`+events+`}]}]}`)
		if fixed, _ := show(Interpret(v, "Debian:12", Target{Name: "a"})); fixed != want {
			t.Errorf("%s: fixed %q, want %q", events, fixed, want)
		}
	}

	// Two ranges that end differently: neither is chosen.
	v := decodeVuln(t, `{"id":"X","affected":[
		{"package":{"ecosystem":"Debian:12","name":"a"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"1"}]}]},
		{"package":{"ecosystem":"Debian:12","name":"a"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"2"}]},
			{"type":"GIT","events":[{"introduced":"0"},{"fixed":"abc"}]}]}]}`)
	if f := Interpret(v, "Debian:12", Target{Name: "a"}); f.FixedVersion != nil {
		t.Errorf("fixed %q, want none", *f.FixedVersion)
	}
}

func TestSeverity(t *testing.T) {
	const critical = `{"type":"CVSS_V3","score":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}`
	for _, tc := range []struct {
		name, record string
		severity     Severity
		score        float64
	}{
		{"v4 over v3", `"severity":[` + critical + `,{"type":"CVSS_V4","score":"CVSS:4.0/AV:L/AC:L/AT:N/PR:L/UI:N/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N"}]`, SeverityMedium, 4.8},
		{"v3.0", `"severity":[{"type":"CVSS_V3","score":"CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}]`, SeverityCritical, 9.8},
		{"negligible", `"severity":[` + critical + `,{"type":"Ubuntu","score":"negligible"}]`, SeverityLow, 9.8},
		{"database word", `"database_specific":{"severity":"MODERATE"}`, SeverityMedium, -1},
		{"broken vector", `"severity":[{"type":"CVSS_V3","score":"CVSS:3.1/AV:X"}]`, SeverityUnknown, -1},
		{"v2 only", `"severity":[{"type":"CVSS_V2","score":"AV:N/AC:L/Au:N/C:P/I:P/A:P"}]`, SeverityUnknown, -1},
		{"odd free-form fields", `"database_specific":[1,2]`, SeverityUnknown, -1},
		{"nothing", `"summary":"Important: not an advisory id"`, SeverityUnknown, -1},
	} {
		f := Interpret(decodeVuln(t, `{"id":"X",`+tc.record+`}`), "Debian:12", Target{Name: "a"})
		if _, score := show(f); f.Severity != tc.severity || score != tc.score {
			t.Errorf("%s: %s %v", tc.name, f.Severity, score)
		}
	}
}

func TestSummaryIsOneBoundedLine(t *testing.T) {
	v := &Vuln{ID: "DEBIAN-CVE-2024-1", Details: "\n\n  A\x1b[31m flaw\u202e in\tfoo.  \nSecond line."}
	f := Interpret(v, "Debian:12", Target{})
	if f.Summary != "A[31m flaw in foo." {
		t.Errorf("summary %q", f.Summary)
	}
	v.Details = strings.Repeat("ы", 100_000)
	f = Interpret(v, "Debian:12", Target{})
	if n := utf8.RuneCountInString(f.Summary); n != maxSummaryLen || !utf8.ValidString(f.Summary) {
		t.Errorf("%d runes", n)
	}
}
