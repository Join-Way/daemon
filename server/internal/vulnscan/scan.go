// Package vulnscan keeps the stored findings of every host up to date
// (ADR-0006): it asks OSV about the installed packages, caches what the
// records say, and applies the CISA KEV catalog.
//
// No database transaction is open during a network call. Nothing marks a host
// as "being scanned", so a crash or a restart leaves it simply due again, and
// the records fetched so far are already cached.
package vulnscan

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/join-way/daemon/server/internal/checks"
	"github.com/join-way/daemon/server/internal/db"
	"github.com/join-way/daemon/server/internal/inventory"
	"github.com/join-way/daemon/server/internal/vulns"
)

const (
	// Rescan is how long after a successful scan a host is scanned again.
	Rescan = 6 * time.Hour
	// The wait after a failed scan: it doubles from FirstRetry up to MaxRetry.
	FirstRetry = 15 * time.Minute
	MaxRetry   = 6 * time.Hour
	// KEVRefresh is how old the catalog may get before it is read again.
	KEVRefresh = 24 * time.Hour

	// ScanTimeout bounds the scan of one host. A first scan of an unpatched
	// host fetches thousands of records, about ten minutes.
	ScanTimeout = 20 * time.Minute
	// startWindow is how long one run keeps starting further scans.
	startWindow = 8 * time.Minute
	// MinInterval is the least time between two scans of one host. An upgrade
	// still shows within minutes.
	MinInterval = 5 * time.Minute
	// A large rpm server has a few thousand questions.
	maxTargets = 20_000

	// Records are fetched in parallel, but politely, and saved in chunks so
	// that a retry continues where a failed scan stopped.
	fetchWorkers = 8
	saveChunk    = 200
	// How often a cached record that is in use has its fetched_at renewed.
	touchAfter = 24 * time.Hour
)

// Scanner scans hosts. OSV, KEV, Pool and Log are required.
type Scanner struct {
	Pool *pgxpool.Pool
	OSV  *vulns.OSVClient
	KEV  *vulns.KEVClient
	Log  *slog.Logger
	Now  func() time.Time

	coverage coverageCache
}

func (s *Scanner) now() time.Time {
	if s.Now != nil {
		return s.Now().UTC()
	}
	return time.Now().UTC()
}

// Backoff is the wait after the given number of failures in a row.
func Backoff(failures int) time.Duration {
	n := max(0, failures-1)
	if n > 10 {
		return MaxRetry
	}
	return min(FirstRetry<<n, MaxRetry)
}

// RunDue scans the hosts that are due, one after another, and returns how many
// it attempted. Only one caller per database does so at a time; another gets
// zero at once.
func (s *Scanner) RunDue(ctx context.Context) (int, error) {
	// The lock lives on a connection of its own: a scan takes minutes, and the
	// pool is small on a small server. Closing the connection releases it.
	conn, err := pgx.ConnectConfig(ctx, s.Pool.Config().ConnConfig)
	if err != nil {
		return 0, err
	}
	defer func() {
		closeCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		_ = conn.Close(closeCtx)
	}()
	locked, err := db.New(conn).TryLockVulnScan(ctx)
	if err != nil || !locked {
		return 0, err
	}

	started := time.Now()
	scanned := 0
	for time.Since(started) < startWindow {
		host, err := db.New(s.Pool).NextDueVulnAgent(ctx, db.NextDueVulnAgentParams{
			Now: s.now(), RescanBefore: s.now().Add(-MinInterval),
		})
		if errors.Is(err, pgx.ErrNoRows) {
			break
		}
		if err != nil {
			return scanned, err
		}
		if err := s.scanHost(ctx, host); err != nil {
			return scanned, err
		}
		scanned++
	}
	return scanned, nil
}

// publicError is what the API may show about a failed scan.
type publicError struct{ err error }

func (e publicError) Error() string { return e.err.Error() }
func (e publicError) Unwrap() error { return e.err }

const internalError = "internal error, see the server log"

// scanHost scans one host and records how it went. It returns an error only
// when nothing could be recorded, which leaves the host due.
func (s *Scanner) scanHost(ctx context.Context, host db.NextDueVulnAgentRow) error {
	scanCtx, cancel := context.WithTimeout(ctx, ScanTimeout)
	defer cancel()
	started := time.Now()

	// Count the attempt before making it: a scan that takes the process down
	// must not be the first thing the restarted server does again. A success
	// resets this.
	now := s.now()
	next := now.Add(Backoff(int(host.VulnFailures) + 1))
	if err := db.New(s.Pool).StartVulnScan(ctx, db.StartVulnScanParams{
		ID: host.ID, AttemptedAt: &now, AttemptedRev: &host.VulnInputRev, NextScanAt: &next,
	}); err != nil {
		return err
	}

	stats, err := s.scan(scanCtx, host)
	log := s.Log.With("agent", host.ID, "hostname", host.Hostname, "took", time.Since(started).Round(time.Millisecond).String())
	switch {
	case err == nil:
		log.Info("vulnerability scan done", "targets", stats.targets, "records_fetched", stats.fetched, "findings", stats.findings)
		return nil
	case errors.Is(ctx.Err(), context.Canceled):
		// Shutting down is not a failure: the host is left as it was, due.
		undoCtx, cancelUndo := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		defer cancelUndo()
		return errors.Join(ctx.Err(), db.New(s.Pool).UndoVulnScanStart(undoCtx, db.UndoVulnScanStartParams{
			ID: host.ID, AttemptedAt: host.VulnAttemptedAt, AttemptedRev: host.VulnAttemptedRev,
			NextScanAt: host.VulnNextScanAt, Failures: host.VulnFailures, Error: host.VulnError,
		}))
	}

	log.Warn("vulnerability scan failed", "records_fetched", stats.fetched, "error", err)
	msg := internalError
	var public publicError
	switch {
	case errors.Is(scanCtx.Err(), context.DeadlineExceeded):
		msg = "the scan took too long; it continues at the next attempt"
	case errors.As(err, &public):
		msg = checks.ShortError(public)
	}
	now = s.now()
	next = now.Add(Backoff(int(host.VulnFailures) + 1))
	recordCtx, cancelRecord := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancelRecord()
	return db.New(s.Pool).RecordVulnScanFailure(recordCtx, db.RecordVulnScanFailureParams{
		ID: host.ID, AttemptedAt: &now, AttemptedRev: &host.VulnInputRev, NextScanAt: &next, Error: &msg,
	})
}

type scanStats struct{ targets, fetched, findings int }

// recordKey is a cached record within one ecosystem.
type recordKey struct{ id, name string }

type recordState struct {
	dropped bool
	fixed   string // empty: no fix
}

func (s *Scanner) scan(ctx context.Context, host db.NextDueVulnAgentRow) (scanStats, error) {
	var stats scanStats
	var stored []inventory.Package
	if err := json.Unmarshal(host.Packages, &stored); err != nil {
		return stats, fmt.Errorf("stored inventory: %w", err)
	}
	var osID, versionID string
	if host.OsID != nil {
		osID = *host.OsID
	}
	if host.OsVersionID != nil {
		versionID = *host.OsVersionID
	}
	ecosystem, supported := vulns.Ecosystem(osID, versionID)
	if !supported {
		// Findings of an earlier, supported version of this host are gone.
		return stats, s.replace(ctx, host, outcome{})
	}
	covered, err := s.covers(ctx, ecosystem)
	if err != nil {
		return stats, publicError{err}
	}
	if !covered {
		if s.recentlyCovered(host, ecosystem) {
			return stats, publicError{errNoLongerCovered}
		}
		return stats, s.replace(ctx, host, outcome{uncovered: ecosystem})
	}

	packages := make([]vulns.Package, len(stored))
	for i, p := range stored {
		packages[i] = vulns.Package{
			Name: p.Name, Version: p.Version, Arch: p.Arch,
			SourceName: p.SourceName, SourceVersion: p.SourceVersion,
		}
	}
	targets := vulns.Targets(vulns.Host{OSID: osID, OSVersionID: versionID, Kernel: host.Kernel}, ecosystem, packages)
	stats.targets = len(targets)

	// Nothing to ask about is not the same as nothing found.
	if len(targets) == 0 {
		return stats, publicError{errors.New("the host reported no packages to check")}
	}
	if len(targets) > maxTargets {
		return stats, publicError{errors.New("the host reported more packages than can be checked")}
	}
	refs, err := s.OSV.QueryBatch(ctx, ecosystem, targets)
	if err != nil {
		return stats, publicError{err}
	}
	states, fetched, err := s.refresh(ctx, ecosystem, targets, refs)
	stats.fetched = fetched
	if err != nil {
		return stats, err
	}
	rows := findings(host.ID, ecosystem, targets, refs, states, sourceVersions(ecosystem, packages))
	stats.findings = len(rows)
	return stats, s.replace(ctx, host, outcome{
		ecosystem: ecosystem, rows: rows,
		kernelChecked: slices.ContainsFunc(targets, func(t vulns.Target) bool { return t.Kernel }),
	})
}

// want is one record to fetch.
type want struct {
	id       string
	modified time.Time
	names    []string // the package names to interpret it for
}

// refresh brings the cache up to date for every record the targets matched and
// returns what it says, and how many records were fetched.
func (s *Scanner) refresh(ctx context.Context, ecosystem string, targets []vulns.Target, refs [][]vulns.VulnRef,
) (map[recordKey]recordState, int, error) {
	// The database keeps microseconds; comparing finer times would make every
	// record look changed.
	modified := map[string]time.Time{}
	names := map[string]map[string]bool{}
	for i, list := range refs {
		for _, ref := range list {
			if t := ref.Modified.Truncate(time.Microsecond); names[ref.ID] == nil || t.After(modified[ref.ID]) {
				modified[ref.ID] = t
			}
			if names[ref.ID] == nil {
				names[ref.ID] = map[string]bool{}
			}
			names[ref.ID][targets[i].Name] = true
		}
	}
	states := map[recordKey]recordState{}
	if len(names) == 0 {
		return states, 0, nil
	}
	ids := make([]string, 0, len(names))
	for id := range names {
		ids = append(ids, id)
	}
	slices.Sort(ids)

	q := db.New(s.Pool)
	now := s.now()
	if err := q.TouchVulnRecords(ctx, db.TouchVulnRecordsParams{
		Now: now, Ecosystem: ecosystem, OsvIds: ids, StaleBefore: now.Add(-touchAfter),
	}); err != nil {
		return nil, 0, err
	}
	cached, err := q.ListVulnRecordStates(ctx, db.ListVulnRecordStatesParams{Ecosystem: ecosystem, OsvIds: ids})
	if err != nil {
		return nil, 0, err
	}
	current := map[recordKey]bool{}
	for _, c := range cached {
		k := recordKey{c.OsvID, c.PackageName}
		if !names[c.OsvID][c.PackageName] {
			continue
		}
		states[k] = recordState{dropped: c.Dropped, fixed: deref(c.FixedVersion)}
		current[k] = c.RulesVersion == vulns.RulesVersion && !modified[c.OsvID].After(c.Modified)
	}

	var wanted []want
	for _, id := range ids {
		w := want{id: id, modified: modified[id]}
		for name := range names[id] {
			if !current[recordKey{id, name}] {
				w.names = append(w.names, name)
			}
		}
		if len(w.names) > 0 {
			slices.Sort(w.names)
			wanted = append(wanted, w)
		}
	}
	fetched, err := s.fetch(ctx, ecosystem, wanted, states)
	return states, fetched, err
}

type fetchResult struct {
	want want
	vuln *vulns.Vuln
	err  error
}

// fetch reads the wanted records, interprets them and saves them in chunks. A
// record OSV does not have is skipped; any other failure stops the fetching,
// but what arrived is still saved.
func (s *Scanner) fetch(ctx context.Context, ecosystem string, wanted []want, states map[recordKey]recordState) (int, error) {
	if len(wanted) == 0 {
		return 0, nil
	}
	fetchCtx, stop := context.WithCancel(ctx)
	defer stop()

	in := make(chan want)
	out := make(chan fetchResult)
	var wg sync.WaitGroup
	for range min(fetchWorkers, len(wanted)) {
		wg.Go(func() {
			for w := range in {
				v, err := s.OSV.GetVuln(fetchCtx, w.id)
				out <- fetchResult{want: w, vuln: v, err: err}
			}
		})
	}
	go func() {
		defer close(out)
		defer wg.Wait()
		defer close(in)
		for _, w := range wanted {
			select {
			case in <- w:
			case <-fetchCtx.Done():
				return
			}
		}
	}()

	fetched := 0
	var failed error
	var chunk []db.UpsertVulnRecordParams
	save := func() {
		// Saved even when the scan is being abandoned: the next one resumes.
		saveCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
		defer cancel()
		if err := s.saveRecords(saveCtx, chunk); err != nil && failed == nil {
			failed = err
			stop()
		}
		chunk = chunk[:0]
	}
	for r := range out {
		switch {
		case errors.Is(r.err, vulns.ErrNotFound):
			s.Log.Warn("osv lists a record it does not have", "id", r.want.id)
			for _, name := range r.want.names {
				delete(states, recordKey{r.want.id, name})
			}
			continue
		case r.err != nil:
			if failed == nil {
				failed = publicError{r.err}
				stop()
			}
			continue
		}
		fetched++
		for _, name := range r.want.names {
			row := interpret(r.vuln, ecosystem, name, r.want.modified, s.now())
			states[recordKey{r.want.id, name}] = recordState{dropped: row.Dropped, fixed: deref(row.FixedVersion)}
			chunk = append(chunk, row)
		}
		if len(chunk) >= saveChunk {
			save()
		}
	}
	if len(chunk) > 0 {
		save()
	}
	if failed == nil && ctx.Err() != nil {
		failed = ctx.Err()
	}
	return fetched, failed
}

// interpret makes the cache row of a record for one package name.
func interpret(v *vulns.Vuln, ecosystem, name string, modified, now time.Time) db.UpsertVulnRecordParams {
	f := vulns.Interpret(v, ecosystem, vulns.Target{Name: name})
	if t, err := time.Parse(time.RFC3339Nano, v.Modified); err == nil {
		if t = t.UTC().Truncate(time.Microsecond); t.After(modified) {
			modified = t
		}
	}
	fixed := f.FixedVersion
	// PostgreSQL text cannot hold a NUL byte; no real version has one.
	if fixed != nil && strings.ContainsRune(*fixed, 0) {
		fixed = nil
	}
	cves := f.CVEs
	if cves == nil {
		cves = []string{}
	}
	return db.UpsertVulnRecordParams{
		OsvID: f.ID, Ecosystem: ecosystem, PackageName: name, Modified: modified,
		RulesVersion: vulns.RulesVersion, CveIds: cves, Summary: f.Summary,
		Severity: string(f.Severity), CvssScore: f.CVSS, FixedVersion: fixed,
		// A record without a CVE is a bugfix advisory (ALBA, RLBA).
		Dropped: f.Drop || len(f.CVEs) == 0, FetchedAt: now,
	}
}

func (s *Scanner) saveRecords(ctx context.Context, rows []db.UpsertVulnRecordParams) error {
	return db.InTx(ctx, s.Pool, func(q *db.Queries, _ pgx.Tx) error {
		if err := q.LockVulnData(ctx); err != nil {
			return err
		}
		var failed error
		q.UpsertVulnRecord(ctx, rows).Exec(func(_ int, err error) {
			if err != nil && failed == nil {
				failed = err
			}
		})
		return failed
	})
}

// sourceVersions gives, for the binary packages of an rpm host that are not
// built with their source's own version (npm in nodejs), that version.
func sourceVersions(ecosystem string, packages []vulns.Package) map[string]string {
	out := map[string]string{}
	if !vulns.HasModules(ecosystem) {
		return out
	}
	for _, p := range packages {
		if p.SourceVersion != "" {
			out[p.Name] = p.SourceVersion
		}
	}
	return out
}

// findings turns the matches into one row per source package and record.
//
// A fix in another module stream is not reachable. A binary with a version of
// its own (npm) says nothing about the stream, so a target of the source's
// version decides when there is one.
func findings(agentID uuid.UUID, ecosystem string, targets []vulns.Target, refs [][]vulns.VulnRef,
	states map[recordKey]recordState, ownVersion map[string]string,
) []db.InsertAgentVulnerabilitiesParams {
	type match struct {
		row              db.InsertAgentVulnerabilitiesParams
		fixable, primary bool
		bySource         bool // installed_version is the one asked about for the source
	}
	modules := vulns.HasModules(ecosystem)
	bySource := map[string][]vulns.Finding{}
	matches := map[[2]string]*match{}
	for i, t := range targets {
		primary := t.Name == t.Source || slices.ContainsFunc(t.Binaries, func(b string) bool { return ownVersion[b] == "" })
		for _, ref := range refs[i] {
			state, ok := states[recordKey{ref.ID, t.Name}]
			if !ok {
				continue // OSV does not have the record
			}
			finding := vulns.Finding{ID: ref.ID, Drop: state.dropped}
			unreachable := false
			if state.fixed != "" {
				finding.FixedVersion = &state.fixed
				unreachable = modules && vulns.OtherStream(t.Source, t.Version, state.fixed)
			}
			fixable := state.fixed != "" && !unreachable
			bySource[t.Source] = append(bySource[t.Source], finding)

			key := [2]string{t.Source, ref.ID}
			m := matches[key]
			if m == nil {
				m = &match{row: db.InsertAgentVulnerabilitiesParams{
					AgentID: agentID, SourceName: t.Source, OsvID: ref.ID, Ecosystem: ecosystem,
					PackageName: t.Name, InstalledVersion: t.Version, FixUnreachable: unreachable, KevIgnored: vulns.KEVIgnored(t.Source),
				}, fixable: fixable, primary: primary, bySource: t.Name == t.Source}
				matches[key] = m
			} else {
				// Link the record that names a fix, judged by a primary target.
				switch {
				case primary && !m.primary && state.fixed != "":
					m.row.PackageName, m.row.FixUnreachable = t.Name, unreachable
					m.fixable, m.primary = fixable, true
				case fixable && !m.fixable && primary == m.primary:
					m.row.PackageName, m.row.FixUnreachable, m.fixable = t.Name, false, true
				}
				if t.Name == t.Source && !m.bySource {
					m.row.InstalledVersion, m.bySource = t.Version, true
				}
			}
			m.row.Packages = append(m.row.Packages, t.Binaries...)
		}
	}

	var rows []db.InsertAgentVulnerabilitiesParams
	sources := make([]string, 0, len(bySource))
	for source := range bySource {
		sources = append(sources, source)
	}
	slices.Sort(sources)
	for _, source := range sources {
		for _, f := range vulns.Merge(bySource[source]) {
			row := matches[[2]string{source, f.ID}].row
			slices.Sort(row.Packages)
			row.Packages = slices.Compact(row.Packages)
			rows = append(rows, row)
		}
	}
	return rows
}

func deref(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

// outcome is what a successful attempt leaves behind. ecosystem is the one the
// findings are from; without it the host could not be checked.
type outcome struct {
	ecosystem string
	uncovered string // an ecosystem the data does not cover
	rows      []db.InsertAgentVulnerabilitiesParams
	// The running kernel is among what was asked about.
	kernelChecked bool
}

// replace swaps the host's findings for those of the outcome in one
// transaction and records the successful attempt. Findings keep their
// first_seen_at. A host deleted meanwhile is left alone. A host whose inputs
// changed meanwhile stays due, because the attempt is recorded for the
// revision that was scanned.
func (s *Scanner) replace(ctx context.Context, host db.NextDueVulnAgentRow, out outcome) error {
	rows := out.rows
	return db.InTx(ctx, s.Pool, func(q *db.Queries, _ pgx.Tx) error {
		if err := q.LockVulnData(ctx); err != nil {
			return err
		}
		if _, err := q.LockVulnAgent(ctx, host.ID); errors.Is(err, pgx.ErrNoRows) {
			return nil
		} else if err != nil {
			return err
		}
		seen, err := q.ListAgentFirstSeen(ctx, host.ID)
		if err != nil {
			return err
		}
		firstSeen := make(map[[2]string]time.Time, len(seen))
		for _, f := range seen {
			firstSeen[[2]string{f.SourceName, f.OsvID}] = f.FirstSeenAt
		}
		now := s.now()
		for i := range rows {
			since, ok := firstSeen[[2]string{rows[i].SourceName, rows[i].OsvID}]
			if !ok {
				since = now
			}
			rows[i].FirstSeenAt = since
		}
		if err := q.DeleteAgentVulnerabilities(ctx, host.ID); err != nil {
			return err
		}
		if len(rows) > 0 {
			if _, err := q.InsertAgentVulnerabilities(ctx, rows); err != nil {
				return fmt.Errorf("save %s findings: %w", out.ecosystem, err)
			}
		}
		if err := q.RecountVulnerabilities(ctx, &host.ID); err != nil {
			return err
		}
		next := now.Add(Rescan)
		var scannedAt *time.Time
		var ecosystem, uncovered *string
		if out.ecosystem != "" {
			scannedAt, ecosystem = &now, &out.ecosystem
		}
		if out.uncovered != "" {
			uncovered = &out.uncovered
		}
		return q.RecordVulnScanSuccess(ctx, db.RecordVulnScanSuccessParams{
			ID: host.ID, ScannedAt: scannedAt, AttemptedAt: &now, AttemptedRev: &host.VulnInputRev, NextScanAt: &next,
			Ecosystem: ecosystem, Uncovered: uncovered, KernelChecked: out.kernelChecked,
		})
	})
}
