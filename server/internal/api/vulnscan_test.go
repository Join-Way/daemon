package api

// The whole path of ADR-0006: heartbeats in, a scan against fake OSV and CISA
// servers, then the API and the alerts. Nothing here touches the network.

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/join-way/daemon/server/internal/alerts"
	"github.com/join-way/daemon/server/internal/jobs"
	"github.com/join-way/daemon/server/internal/vulns"
	"github.com/join-way/daemon/server/internal/vulnscan"
)

const kernelRelease = "6.1.0-9-amd64"

// fakeRecord is a record of the fake OSV. It affects the listed versions of
// one package.
type fakeRecord struct {
	id, ecosystem, pkg string
	versions           []string
	cves               []string
	fixed, urgency     string
	severity           string // CVSS v3.1 vector
}

func (r fakeRecord) json(modified string) map[string]any {
	events := []any{map[string]any{"introduced": "0"}}
	if r.fixed != "" {
		events = append(events, map[string]any{"fixed": r.fixed})
	}
	affected := map[string]any{
		"package": map[string]any{"ecosystem": r.ecosystem, "name": r.pkg},
		"ranges":  []any{map[string]any{"type": "ECOSYSTEM", "events": events}},
	}
	if r.urgency != "" {
		affected["ecosystem_specific"] = map[string]any{"urgency": r.urgency}
	}
	out := map[string]any{
		"id": r.id, "modified": modified, "upstream": r.cves,
		"summary": "Flaw " + r.id, "affected": []any{affected},
	}
	if r.severity != "" {
		out["severity"] = []any{map[string]any{"type": "CVSS_V3", "score": r.severity}}
	}
	return out
}

type fakeSources struct {
	mu        sync.Mutex
	records   map[string]fakeRecord
	modified  map[string]string
	kev       []string
	fetched   map[string]int
	queries   int
	failBatch bool
	failID    string // GetVuln of this record fails
	missing   string // listed, but GetVuln answers 404
	onBatch   func()
	url       string
}

const (
	cvssCritical = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
	cvssHigh     = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"
)

func newFakeSources(t *testing.T, records ...fakeRecord) *fakeSources {
	t.Helper()
	f := &fakeSources{records: map[string]fakeRecord{}, modified: map[string]string{}, fetched: map[string]int{}}
	for _, r := range records {
		f.add(r)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/querybatch", f.batch)
	mux.HandleFunc("GET /v1/vulns/{id}", f.vuln)
	mux.HandleFunc("GET /kev", f.catalog)
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	f.url = srv.URL
	return f
}

func (f *fakeSources) add(r fakeRecord) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.records[r.id] = r
	f.modified[r.id] = "2026-12-01T10:00:00.123456789Z"
}

func (f *fakeSources) batch(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Queries []struct {
			Package struct{ Ecosystem, Name string }
			Version string
		}
	}
	_ = json.NewDecoder(r.Body).Decode(&req)
	canary := len(req.Queries) == 1 && req.Queries[0].Version == ""
	f.mu.Lock()
	f.queries++
	fail, hook := f.failBatch, f.onBatch
	if canary {
		hook = nil
	}
	ids := make([]string, 0, len(f.records))
	for id := range f.records {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	byPackage := map[[2]string][]fakeRecord{}
	for _, id := range ids {
		rec := f.records[id]
		byPackage[[2]string{rec.ecosystem, rec.pkg}] = append(byPackage[[2]string{rec.ecosystem, rec.pkg}], rec)
	}
	results := make([]any, len(req.Queries))
	for i, q := range req.Queries {
		list := []any{}
		for _, rec := range byPackage[[2]string{q.Package.Ecosystem, q.Package.Name}] {
			if q.Version == "" || slices.Contains(rec.versions, q.Version) {
				list = append(list, map[string]any{"id": rec.id, "modified": f.modified[rec.id]})
			}
		}
		results[i] = map[string]any{"vulns": list}
	}
	f.mu.Unlock()
	if hook != nil {
		hook()
	}
	if fail {
		http.Error(w, "no", http.StatusBadRequest) // not retried
		return
	}
	_ = json.NewEncoder(w).Encode(map[string]any{"results": results})
}

func (f *fakeSources) vuln(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	f.mu.Lock()
	defer f.mu.Unlock()
	rec, ok := f.records[id]
	switch {
	case id == f.failID:
		http.Error(w, "no", http.StatusBadRequest)
	case !ok || id == f.missing:
		http.NotFound(w, r)
	default:
		f.fetched[id]++
		_ = json.NewEncoder(w).Encode(rec.json(f.modified[id]))
	}
}

func (f *fakeSources) catalog(w http.ResponseWriter, _ *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var list []any
	for i := range 1000 { // the client refuses an implausibly short catalog
		list = append(list, map[string]any{"cveID": fmt.Sprintf("CVE-1999-%04d", i), "dateAdded": "2022-01-01"})
	}
	for _, cve := range f.kev {
		list = append(list, map[string]any{"cveID": cve, "dateAdded": "2026-11-30", "vulnerabilityName": "exploited"})
	}
	_ = json.NewEncoder(w).Encode(map[string]any{"count": len(list), "vulnerabilities": list})
}

func (f *fakeSources) fetchCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := 0
	for _, c := range f.fetched {
		n += c
	}
	return n
}

// failLast is the transport of an OSV client. It holds back a failed record
// answer until the client has read arrive whole records: the failure cancels
// the other requests, so what is saved would otherwise depend on timing.
type failLast struct {
	t      *testing.T
	arrive int
	read   chan struct{} // one value per record read to its end
}

func (l *failLast) RoundTrip(r *http.Request) (*http.Response, error) {
	resp, err := http.DefaultTransport.RoundTrip(r)
	if err != nil || !strings.HasPrefix(r.URL.Path, "/v1/vulns/") {
		return resp, err
	}
	switch resp.StatusCode {
	case http.StatusOK:
		resp.Body = &readBody{ReadCloser: resp.Body, read: l.read}
	case http.StatusBadRequest:
		timeout := time.After(10 * time.Second)
		for n := range l.arrive {
			select {
			case <-l.read:
			case <-r.Context().Done():
				_ = resp.Body.Close()
				return nil, r.Context().Err()
			case <-timeout:
				l.t.Errorf("%d of %d records were read before the failure", n, l.arrive)
				return resp, nil
			}
		}
	}
	return resp, nil
}

// readBody reports on Close that its reader got all of it.
type readBody struct {
	io.ReadCloser
	read chan<- struct{}
	eof  bool
}

func (b *readBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	b.eof = b.eof || err == io.EOF
	return n, err
}

func (b *readBody) Close() error {
	if b.eof {
		b.eof = false
		select {
		case b.read <- struct{}{}:
		default: // nothing is waiting for it
		}
	}
	return b.ReadCloser.Close()
}

type scanEnv struct {
	*env
	sources *fakeSources
	scanner *vulnscan.Scanner
	clock   time.Time
}

func newScanEnv(t *testing.T, records ...fakeRecord) *scanEnv {
	t.Helper()
	se := &scanEnv{env: newEnv(t), sources: newFakeSources(t, records...), clock: time.Now().UTC().Truncate(time.Second)}
	se.scanner = &vulnscan.Scanner{
		Pool: se.pool,
		OSV:  vulns.NewOSVClient(se.sources.url, nil),
		KEV:  vulns.NewKEVClient(se.sources.url+"/kev", nil),
		Log:  slog.New(slog.NewTextHandler(io.Discard, nil)),
		Now:  func() time.Time { return se.clock },
	}
	return se
}

func (e *scanEnv) scan(want int) {
	e.t.Helper()
	got, err := e.scanner.RunDue(context.Background())
	if err != nil {
		e.t.Fatal(err)
	}
	if got != want {
		e.t.Fatalf("scanned %d hosts, want %d", got, want)
	}
}

func (e *scanEnv) refreshKEV(want bool) {
	e.t.Helper()
	got, err := e.scanner.RefreshKEV(context.Background())
	if err != nil {
		e.t.Fatal(err)
	}
	if got != want {
		e.t.Fatalf("catalog read = %v, want %v", got, want)
	}
}

func (e *scanEnv) alerts(th alerts.Thresholds) alerts.Counts {
	e.t.Helper()
	counts, err := alerts.Evaluate(context.Background(), e.pool, th, time.Now().UTC(), false)
	if err != nil {
		e.t.Fatal(err)
	}
	return counts
}

func scanThresholds() alerts.Thresholds { return jobs.Thresholds(testConfigForAlerts()) }

func pkg(name, version string, source ...string) map[string]any {
	p := map[string]any{"name": name, "version": version, "arch": "amd64"}
	if len(source) > 0 {
		p["source_name"] = source[0]
	}
	if len(source) > 1 {
		p["source_version"] = source[1]
	}
	return p
}

func debianHost(name, kernel, version string) map[string]any {
	h := withHostname(name)
	h["kernel"], h["os_id"], h["os_version_id"] = kernel, "debian", version
	return h
}

var debianPackages = []any{
	pkg("libssl3", "3.0.1-1", "openssl"),
	pkg("openssl", "3.0.1-1"),
	pkg("curl", "7.88-1"),
	pkg("libstdc++6", "12.2-1", "gcc-12"),
	pkg("linux-image-"+kernelRelease, "6.1.27-1", "linux-signed-amd64", "6.1.27+1"),
	pkg("linux-image-6.1.0-8-amd64", "6.1.25-1", "linux-signed-amd64", "6.1.25+1"),
}

func debRecord(id, source, version, fixed, vector string, cves ...string) fakeRecord {
	return fakeRecord{
		id: id, ecosystem: "Debian:12", pkg: source, versions: []string{version},
		cves: cves, fixed: fixed, severity: vector,
	}
}

func debianRecords() []fakeRecord {
	unimportant := debRecord("DEBIAN-CVE-2026-9001", "curl", "7.88-1", "", "", "CVE-2026-9001")
	unimportant.urgency = "unimportant"
	return []fakeRecord{
		debRecord("DEBIAN-CVE-2026-0001", "openssl", "3.0.1-1", "3.0.1-2", cvssCritical, "CVE-2026-0001"),
		debRecord("DEBIAN-CVE-2026-0002", "openssl", "3.0.1-1", "", cvssHigh, "CVE-2026-0002"),
		debRecord("DEBIAN-CVE-2026-0003", "curl", "7.88-1", "7.88-2", cvssHigh, "CVE-2026-0003"),
		debRecord("DEBIAN-CVE-2026-0004", "linux", "6.1.27-1", "6.1.90-1", cvssHigh, "CVE-2026-0004"),
		debRecord("DEBIAN-CVE-2026-0005", "gcc-12", "12.2-1", "", "", "CVE-2026-0005"),
		unimportant,
		// Debian 13 is a release the data covers, with nothing for these versions.
		{id: "DEBIAN-CVE-2026-1300", ecosystem: "Debian:13", pkg: "openssl", cves: []string{"CVE-2026-1300"}},
		debRecord("ALBA-2026-1", "curl", "7.88-1", "7.88-2", cvssCritical), // no CVE: a bugfix advisory
	}
}

func (e *scanEnv) debian(name string) (id, token string) {
	e.t.Helper()
	id, token = e.register(name)
	if status := e.heartbeat(token, map[string]any{"host": debianHost(name, kernelRelease, "12"), "packages": debianPackages}); status != 204 {
		e.t.Fatalf("heartbeat: %d", status)
	}
	return id, token
}

func (e *scanEnv) vulnerabilities(id string) map[string]any {
	e.t.Helper()
	status, body, _ := e.do("GET", "/api/v1/agents/"+id+"/vulnerabilities", adminToken, nil)
	if status != 200 {
		e.t.Fatalf("vulnerabilities: %d %v", status, body)
	}
	return body
}

func (e *scanEnv) findings(id, query string) (int, []map[string]any) {
	e.t.Helper()
	status, body, _ := e.do("GET", "/api/v1/agents/"+id+"/vulnerability-findings"+query, adminToken, nil)
	if status != 200 {
		e.t.Fatalf("findings %q: %d %v", query, status, body)
	}
	var out []map[string]any
	for _, v := range body["vulnerabilities"].([]any) {
		out = append(out, v.(map[string]any))
	}
	return int(body["total"].(float64)), out
}

func ids(list []map[string]any) []string {
	out := []string{}
	for _, v := range list {
		out = append(out, strings.TrimPrefix(v["id"].(string), "DEBIAN-CVE-2026-"))
	}
	return out
}

func packageNames(body map[string]any) []string {
	out := []string{}
	for _, p := range body["packages"].([]any) {
		out = append(out, p.(map[string]any)["source_name"].(string))
	}
	return out
}

func checkCounts(t *testing.T, summary map[string]any, total, critical, high, exploited, fixable, exploitedFixable int) {
	t.Helper()
	got := []any{summary["total"], summary["critical"], summary["high"], summary["known_exploited"], summary["fixable"], summary["exploited_fixable"]}
	want := []any{float64(total), float64(critical), float64(high), float64(exploited), float64(fixable), float64(exploitedFixable)}
	if !slices.Equal(got, want) {
		t.Errorf("counts (total, critical, high, exploited, fixable, exploited_fixable) = %v, want %v", got, want)
	}
}

func TestVulnerabilityScanGroupsAndPagesFindings(t *testing.T) {
	e := newScanEnv(t, debianRecords()...)
	e.sources.kev = []string{"CVE-2026-0004"}
	e.refreshKEV(true)
	id, _ := e.debian("web-1")
	e.scan(1)

	body := e.vulnerabilities(id)
	if body["status"] != "ok" || body["scanned_at"] == nil || body["error"] != nil || body["kev_updated_at"] == nil {
		t.Fatalf("state: %v", body)
	}
	checkCounts(t, body["summary"].(map[string]any), 5, 1, 3, 1, 3, 1)
	// Exploited with a fix, then critical, then high, then total.
	if got := packageNames(body); !slices.Equal(got, []string{"linux", "openssl", "curl", "gcc-12"}) {
		t.Fatalf("packages: %v", got)
	}
	packages := body["packages"].([]any)
	linux, openssl, gcc := packages[0].(map[string]any), packages[1].(map[string]any), packages[3].(map[string]any)
	// Only the running kernel counts, under the version of its image.
	if linux["installed_version"] != "6.1.27-1" || linux["needs_reboot"] != true ||
		linux["fix_command"] != "sudo apt-get update && sudo apt-get dist-upgrade" ||
		fmt.Sprint(linux["packages"]) != "[linux-image-"+kernelRelease+"]" {
		t.Errorf("linux: %v", linux)
	}
	if openssl["fix_command"] != "sudo apt-get update && sudo apt-get install --only-upgrade libssl3 openssl" ||
		openssl["needs_reboot"] != false || openssl["total"] != float64(2) || openssl["fixable"] != float64(1) {
		t.Errorf("openssl: %v", openssl)
	}
	if gcc["fix_command"] != nil {
		t.Errorf("gcc: %v", gcc)
	}

	total, all := e.findings(id, "")
	if total != 5 || !slices.Equal(ids(all), []string{"0004", "0001", "0002", "0003", "0005"}) {
		t.Errorf("all: %d %v", total, ids(all))
	}
	first := all[0]
	if first["url"] != "https://osv.dev/vulnerability/DEBIAN-CVE-2026-0004" || first["known_exploited"] != true ||
		first["kev_added_at"] != "2026-11-30T00:00:00Z" || first["fixed_version"] != "6.1.90-1" || first["severity"] != "high" {
		t.Errorf("finding: %v", first)
	}
	for query, want := range map[string][]string{
		"?filter=fixable":                       {"0004", "0001", "0003"},
		"?filter=exploited":                     {"0004"},
		"?limit=2&offset=1":                     {"0001", "0002"},
		"?source_name=openssl":                  {"0001", "0002"},
		"?source_name=gcc-12":                   {"0005"},
		"?source_name=nothing":                  {},
		"?filter=fixable&source_name=gtk%2B3.0": {},
		"?offset=100":                           {},
	} {
		if _, got := e.findings(id, query); !slices.Equal(ids(got), want) {
			t.Errorf("%s: %v, want %v", query, ids(got), want)
		}
	}
	if total, got := e.findings(id, "?limit=1"); total != 5 || len(got) != 1 {
		t.Errorf("limit=1: total %d, %d rows", total, len(got))
	}
	for _, bad := range []string{"?limit=0", "?limit=501", "?offset=-1", "?filter=some"} {
		if status, _, _ := e.do("GET", "/api/v1/agents/"+id+"/vulnerability-findings"+bad, adminToken, nil); status != 422 {
			t.Errorf("%s: %d", bad, status)
		}
	}
	if status, _, _ := e.do("GET", "/api/v1/agents/"+uuid.NewString()+"/vulnerability-findings", adminToken, nil); status != 404 {
		t.Errorf("unknown agent: %d", status)
	}
	if status, _, _ := e.do("GET", "/api/v1/agents/"+id+"/vulnerability-findings", "", nil); status != 401 {
		t.Errorf("no token: %d", status)
	}
	summary := e.agents()[0]["vulnerabilities"].(map[string]any)
	checkCounts(t, summary, 5, 1, 3, 1, 3, 1)
}

func TestRescanKeepsFirstSeenAndTriggersOnlyOnChanges(t *testing.T) {
	e := newScanEnv(t, debianRecords()...)
	id, token := e.debian("web-1")
	e.scan(1)
	_, before := e.findings(id, "")
	fetched := e.sources.fetchCount()
	e.scan(0)

	beat := func(kernel, version string, packages []any) {
		t.Helper()
		extra := map[string]any{"host": debianHost("web-1", kernel, version)}
		if packages != nil {
			extra["packages"] = packages
		}
		if status := e.heartbeat(token, extra); status != 204 {
			t.Fatalf("heartbeat: %d", status)
		}
	}
	// Heartbeats without a change, with or without the list, in any order.
	beat(kernelRelease, "12", nil)
	reordered := slices.Clone(debianPackages)
	slices.Reverse(reordered)
	beat(kernelRelease, "12", reordered)
	e.scan(0)

	// Six hours later: scanned again, nothing fetched again.
	e.clock = e.clock.Add(vulnscan.Rescan)
	e.scan(1)
	_, after := e.findings(id, "")
	if got := e.sources.fetchCount(); got != fetched {
		t.Errorf("fetched %d records again", got-fetched)
	}
	if len(after) != len(before) || after[0]["first_seen_at"] != before[0]["first_seen_at"] {
		t.Errorf("first_seen_at changed: %v -> %v", before[0]["first_seen_at"], after[0]["first_seen_at"])
	}

	// A changed record is fetched again.
	e.sources.mu.Lock()
	e.sources.modified["DEBIAN-CVE-2026-0003"] = "2026-12-02T10:00:00Z"
	e.sources.mu.Unlock()
	e.clock = e.clock.Add(vulnscan.Rescan)
	e.scan(1)
	if got := e.sources.fetchCount(); got != fetched+1 {
		t.Errorf("fetched %d records after one changed", got-fetched)
	}
	// So are records read by older rules.
	e.exec("UPDATE vulnerability_records SET rules_version = 0 WHERE osv_id = 'DEBIAN-CVE-2026-0001'")
	e.clock = e.clock.Add(vulnscan.Rescan)
	e.scan(1)
	if got := e.sources.fetchCount(); got != fetched+2 {
		t.Errorf("fetched %d records after a rules change", got-fetched)
	}

	// A new running kernel, a new OS version or new packages: due after the
	// minimum interval.
	beat("6.1.0-8-amd64", "12", nil)
	e.clock = e.clock.Add(vulnscan.MinInterval)
	e.scan(1)
	if got := packageNames(e.vulnerabilities(id)); slices.Contains(got, "linux") {
		t.Errorf("the old kernel's findings stayed: %v", got)
	}
	beat("6.1.0-8-amd64", "13", nil)
	e.clock = e.clock.Add(vulnscan.MinInterval)
	e.scan(1)
	beat("6.1.0-8-amd64", "12", nil)
	e.clock = e.clock.Add(vulnscan.MinInterval)
	e.scan(1)
	// A source field alone changes what a package is matched as.
	changed := slices.Clone(debianPackages)
	changed[2] = pkg("curl", "7.88-1", "curl-src")
	beat("6.1.0-8-amd64", "12", changed)
	e.clock = e.clock.Add(vulnscan.MinInterval)
	e.scan(1)
	if got := packageNames(e.vulnerabilities(id)); slices.Contains(got, "curl") {
		t.Errorf("curl still listed: %v", got)
	}
}

func TestFailedScanKeepsFindingsAndBacksOff(t *testing.T) {
	e := newScanEnv(t, debianRecords()...)
	id, _ := e.debian("web-1")
	e.scan(1)
	scannedAt := e.vulnerabilities(id)["scanned_at"]

	e.sources.failBatch = true
	e.clock = e.clock.Add(vulnscan.Rescan)
	e.scan(1)
	body := e.vulnerabilities(id)
	if body["status"] != "error" || !strings.Contains(body["error"].(string), "querybatch") ||
		body["scanned_at"] != scannedAt || len(body["packages"].([]any)) != 4 {
		t.Fatalf("after a failure: %v", body)
	}
	checkCounts(t, body["summary"].(map[string]any), 5, 1, 3, 0, 3, 0)
	if total, _ := e.findings(id, ""); total != 5 {
		t.Errorf("findings: %d", total)
	}

	for _, wait := range []time.Duration{15 * time.Minute, 30 * time.Minute, time.Hour} {
		e.clock = e.clock.Add(wait - time.Second)
		e.scan(0)
		e.clock = e.clock.Add(time.Second)
		e.scan(1)
	}
	e.sources.failBatch = false
	e.clock = e.clock.Add(vulnscan.MaxRetry)
	e.scan(1)
	body = e.vulnerabilities(id)
	if body["status"] != "ok" || body["error"] != nil || body["scanned_at"] == scannedAt {
		t.Errorf("after recovery: %v", body)
	}
	if n := e.count("SELECT vuln_failures FROM agents"); n != 0 {
		t.Errorf("%d failures left", n)
	}
	if vulnscan.Backoff(100) != vulnscan.MaxRetry {
		t.Error("backoff is not capped")
	}
}

func TestInterruptedFetchResumesAndMissingRecordsAreSkipped(t *testing.T) {
	e := newScanEnv(t, debianRecords()...)
	e.sources.failID = "DEBIAN-CVE-2026-0005"
	e.sources.missing = "DEBIAN-CVE-2026-0002"
	// Seven records are wanted, fewer than the workers, so all are asked for at
	// once. Five arrive; 0002 is missing and 0005 fails after them.
	e.scanner.OSV = vulns.NewOSVClient(e.sources.url, &http.Client{
		Transport: &failLast{t: t, arrive: 5, read: make(chan struct{}, 5)},
	})
	id, _ := e.debian("web-1")
	e.scan(1)
	body := e.vulnerabilities(id)
	if body["status"] != "error" || body["scanned_at"] != nil || len(body["packages"].([]any)) != 0 {
		t.Fatalf("after a failed fetch: %v", body)
	}

	e.sources.failID = ""
	before := e.sources.fetchCount()
	e.clock = e.clock.Add(vulnscan.FirstRetry)
	e.scan(1)
	// Only the failed record: what arrived the first time was saved.
	if got := e.sources.fetchCount() - before; got != 1 {
		t.Errorf("second attempt fetched %d records, want 1", got)
	}
	total, list := e.findings(id, "")
	if total != 4 || slices.Contains(ids(list), "0002") {
		t.Errorf("findings without the missing record: %d %v", total, ids(list))
	}
}

func TestChangesDuringAScan(t *testing.T) {
	e := newScanEnv(t, debianRecords()...)
	id, token := e.debian("web-1")

	// The inventory changes while OSV is being asked: the host stays due.
	var once sync.Once
	e.sources.onBatch = func() {
		once.Do(func() {
			e.heartbeat(token, map[string]any{"host": debianHost("web-1", kernelRelease, "12"), "packages": debianPackages[:3]})
		})
	}
	e.scan(1)
	e.clock = e.clock.Add(vulnscan.MinInterval)
	e.scan(1)
	if got := packageNames(e.vulnerabilities(id)); !slices.Equal(got, []string{"openssl", "curl"}) {
		t.Errorf("packages: %v", got)
	}

	// The host is deleted while OSV is being asked: nothing to report.
	e.sources.onBatch = func() {
		if status, _, _ := e.do("DELETE", "/api/v1/agents/"+id, adminToken, nil); status != 204 && status != 404 {
			t.Errorf("delete: %d", status)
		}
	}
	e.clock = e.clock.Add(vulnscan.Rescan)
	e.scan(1)
	if n := e.count("SELECT count(*) FROM agent_vulnerabilities"); n != 0 {
		t.Errorf("%d findings of a deleted host", n)
	}
}

func TestOnlyOneScanRunsAtATime(t *testing.T) {
	e := newScanEnv(t, debianRecords()...)
	e.debian("web-1")
	entered, release := make(chan struct{}), make(chan struct{})
	e.sources.onBatch = func() { close(entered); <-release }
	done := make(chan error, 1)
	go func() {
		_, err := e.scanner.RunDue(context.Background())
		done <- err
	}()
	<-entered
	e.scan(0)
	close(release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestShutdownLeavesTheHostDue(t *testing.T) {
	e := newScanEnv(t, debianRecords()...)
	id, _ := e.debian("web-1")
	ctx, cancel := context.WithCancel(context.Background())
	e.sources.onBatch = cancel
	if _, err := e.scanner.RunDue(ctx); err == nil {
		t.Fatal("a cancelled scan reported success")
	}
	if body := e.vulnerabilities(id); body["status"] != "pending" || body["error"] != nil {
		t.Errorf("after a shutdown: %v", body)
	}
	e.sources.onBatch = nil
	e.scan(1)
}

func TestUnsupportedOldAndDisabledHosts(t *testing.T) {
	e := newScanEnv(t, debianRecords()...)
	empty := func(body map[string]any, status string) {
		t.Helper()
		if body["status"] != status || body["scanned_at"] != nil || len(body["packages"].([]any)) != 0 {
			t.Errorf("want an empty %s: %v", status, body)
		}
		checkCounts(t, body["summary"].(map[string]any), 0, 0, 0, 0, 0, 0)
	}

	old, oldToken := e.register("old-agent")
	e.heartbeat(oldToken, map[string]any{"packages": debianPackages})
	e.scan(0)
	empty(e.vulnerabilities(old), "pending")

	// A host that moves to a distribution that is not covered loses its findings.
	id, token := e.debian("web-1")
	e.scan(1)
	arch := withHostname("web-1")
	arch["os_id"], arch["os_version_id"] = "arch", "rolling"
	e.heartbeat(token, map[string]any{"host": arch})
	empty(e.vulnerabilities(id), "unsupported")
	queries := e.sources.queries
	e.clock = e.clock.Add(vulnscan.MinInterval)
	e.scan(1)
	empty(e.vulnerabilities(id), "unsupported")
	if total, list := e.findings(id, ""); total != 0 || len(list) != 0 {
		t.Errorf("findings of an unsupported host: %d", total)
	}
	if e.sources.queries != queries {
		t.Error("OSV was asked about an unsupported host")
	}
	if n := e.count("SELECT count(*) FROM agent_vulnerabilities"); n != 0 {
		t.Errorf("%d findings kept", n)
	}

	// Switched off: no findings shown, and no job that could reach the network.
	off := newScanEnv(t, debianRecords()...)
	offID, _ := off.debian("web-2")
	off.scan(1)
	off.server.Config.VulnScan = false
	body := off.vulnerabilities(offID)
	if body["status"] != "disabled" || len(body["packages"].([]any)) != 0 {
		t.Errorf("disabled: %v", body)
	}
	if total, _ := off.findings(offID, ""); total != 0 {
		t.Errorf("disabled findings: %d", total)
	}
}

func TestExploitedVulnerabilitiesAlert(t *testing.T) {
	e := newScanEnv(t, debianRecords()...)
	id, token := e.debian("web-1")
	e.scan(1)
	th := scanThresholds()
	if c := e.alerts(th); c.Opened != 0 {
		t.Fatalf("alerts without a catalog: %+v", c)
	}

	// The catalog arrives: curl's has a fix, openssl's 0002 and gcc's do not.
	e.sources.kev = []string{"CVE-2026-0002", "CVE-2026-0003", "CVE-2026-0005"}
	e.refreshKEV(true)
	checkCounts(t, e.vulnerabilities(id)["summary"].(map[string]any), 5, 1, 3, 3, 3, 1)
	if c := e.alerts(th); c.Opened != 1 {
		t.Fatalf("opened %+v", c)
	}
	_, body, _ := e.do("GET", "/api/v1/alerts", adminToken, nil)
	alert := body["alerts"].([]any)[0].(map[string]any)
	details := alert["details"].(map[string]any)
	if alert["kind"] != "exploited_vulnerabilities" || alert["severity"] != "critical" || alert["subject"] != "web-1" ||
		details["package"] != "curl" || fmt.Sprint(details["cves"]) != "[CVE-2026-0003]" ||
		details["command"] != "sudo apt-get update && sudo apt-get install --only-upgrade curl" || details["reboot"] != false {
		t.Errorf("alert: %v", alert)
	}
	if c := e.alerts(th); c != (alerts.Counts{}) {
		t.Errorf("a second evaluation changed %+v", c)
	}

	// Read within a day, the catalog is not downloaded again.
	e.refreshKEV(false)

	// Upgraded: the alert resolves after the rescan.
	upgraded := slices.Clone(debianPackages)
	upgraded[2] = pkg("curl", "7.88-2")
	e.heartbeat(token, map[string]any{"host": debianHost("web-1", kernelRelease, "12"), "packages": upgraded})
	e.clock = e.clock.Add(vulnscan.MinInterval)
	e.scan(1)
	if c := e.alerts(th); c.Resolved != 1 || c.Opened != 0 {
		t.Errorf("after the upgrade: %+v", c)
	}

	// An entry leaving the catalog and coming back; then the switch.
	e.sources.kev = []string{"CVE-2026-0001"}
	e.clock = e.clock.Add(vulnscan.KEVRefresh)
	e.refreshKEV(true)
	if c := e.alerts(th); c.Opened != 1 {
		t.Errorf("openssl: %+v", c)
	}
	off := th
	off.VulnScan = false
	if c := e.alerts(off); c.Resolved != 1 {
		t.Errorf("switched off: %+v", c)
	}
	if c := e.alerts(th); c.Opened != 1 {
		t.Errorf("switched on: %+v", c)
	}
	if status, _, _ := e.do("DELETE", "/api/v1/agents/"+id, adminToken, nil); status != 204 {
		t.Fatalf("delete: %d", status)
	}
	if n := e.count("SELECT count(*) FROM alerts WHERE resolved_at IS NULL"); n != 0 {
		t.Errorf("%d alerts left of a deleted host", n)
	}
}

func TestBrokenCatalogKeepsTheOldOne(t *testing.T) {
	e := newScanEnv(t)
	e.sources.kev = []string{"CVE-2026-0001"}
	e.refreshKEV(true)
	bad := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"vulnerabilities": []}`))
	}))
	t.Cleanup(bad.Close)
	e.scanner.KEV = vulns.NewKEVClient(bad.URL, nil)
	e.clock = e.clock.Add(vulnscan.KEVRefresh)
	if _, err := e.scanner.RefreshKEV(context.Background()); err == nil {
		t.Fatal("an empty catalog was accepted")
	}
	if n := e.count("SELECT count(*) FROM kev_entries"); n != 1001 {
		t.Errorf("%d entries", n)
	}
}

func TestUnusedRecordsAreDeletedAfter90Days(t *testing.T) {
	e := newScanEnv(t, debianRecords()...)
	id, _ := e.debian("web-1")
	e.scan(1)
	records := e.count("SELECT count(*) FROM vulnerability_records")
	later := e.clock.AddDate(0, 0, jobs.UnusedVulnRecordDays+1)
	c := testConfigForAlerts()
	c.RetentionRawDays, c.Retention5mDays, c.Retention1hDays, c.RetentionCheckResultsDays, c.RetentionInventoryDays = 7, 90, 730, 30, 365
	deleted, err := jobs.RunRetention(context.Background(), e.pool, c, later)
	if err != nil {
		t.Fatal(err)
	}
	// The dropped ones (unimportant, no CVE) are referred to by no host.
	if deleted["vulnerability_records"] != 2 || e.count("SELECT count(*) FROM vulnerability_records") != records-2 {
		t.Errorf("deleted %d of %d", deleted["vulnerability_records"], records)
	}
	e.do("DELETE", "/api/v1/agents/"+id, adminToken, nil)
	if deleted, err = jobs.RunRetention(context.Background(), e.pool, c, later); err != nil {
		t.Fatal(err)
	}
	if deleted["vulnerability_records"] != int64(records-2) {
		t.Errorf("after deleting the host: %d", deleted["vulnerability_records"])
	}
}

// An unpatched host with an old kernel has about 12,000 findings.
func TestTwelveThousandFindings(t *testing.T) {
	const kernel, rest = 11_700, 300
	var records []fakeRecord
	for i := range kernel + rest {
		source, version := "linux", "6.1.27-1"
		if i >= kernel {
			source, version = "openssl", "3.0.1-1"
		}
		fixed := version + "+u1"
		if i%3 == 0 {
			fixed = ""
		}
		records = append(records, debRecord(fmt.Sprintf("DEBIAN-CVE-2025-%05d", i), source, version, fixed, cvssHigh,
			fmt.Sprintf("CVE-2025-%05d", i)))
	}
	e := newScanEnv(t, records...)
	e.sources.kev = []string{"CVE-2025-00001"}
	e.refreshKEV(true)
	id, _ := e.debian("web-1")

	start := time.Now()
	e.scan(1)
	t.Logf("first scan, %d records from a local server: %v", len(records), time.Since(start))
	e.clock = e.clock.Add(vulnscan.Rescan)
	start = time.Now()
	e.scan(1)
	t.Logf("rescan from the cache: %v", time.Since(start))

	timed := func(what string, f func()) {
		t.Helper()
		start := time.Now()
		f()
		took := time.Since(start)
		t.Logf("%s: %v", what, took)
		if took > 5*time.Second {
			t.Errorf("%s took %v", what, took)
		}
	}
	timed("fleet list", func() { e.agents() })
	timed("grouped packages", func() {
		body := e.vulnerabilities(id)
		checkCounts(t, body["summary"].(map[string]any), 12000, 0, 12000, 1, 8000, 1)
	})
	timed("first page", func() {
		if total, page := e.findings(id, ""); total != 12000 || len(page) != 100 {
			t.Errorf("total %d, %d rows", total, len(page))
		}
	})
	timed("last page", func() {
		if _, page := e.findings(id, "?limit=500&offset=11500"); len(page) != 500 {
			t.Errorf("%d rows", len(page))
		}
	})
	timed("alert evaluation", func() { e.alerts(scanThresholds()) })
	timed("catalog refresh", func() {
		e.clock = e.clock.Add(vulnscan.KEVRefresh)
		e.refreshKEV(true)
	})
}
