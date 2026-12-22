package vulnscan

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/join-way/daemon/server/internal/db"
)

// RefreshKEV reads the CISA catalog when the stored one is older than
// KEVRefresh, and applies it to the cached records and the stored counts at
// once. A failure keeps the previous catalog. It reports whether it read one.
func (s *Scanner) RefreshKEV(ctx context.Context) (bool, error) {
	updated, err := db.New(s.Pool).GetKEVUpdatedAt(ctx)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
	case err != nil:
		return false, err
	case s.now().Sub(updated) < KEVRefresh-time.Minute:
		return false, nil
	}
	entries, err := s.KEV.Fetch(ctx)
	if err != nil {
		return false, err
	}
	rows := make([]db.InsertKEVEntriesParams, len(entries))
	for i, e := range entries {
		rows[i] = db.InsertKEVEntriesParams{Cve: e.CVE, Name: e.Name, Ransomware: e.Ransomware}
		if !e.DateAdded.IsZero() {
			rows[i].DateAdded = &entries[i].DateAdded
		}
	}
	var changed int64
	err = db.InTx(ctx, s.Pool, func(q *db.Queries, _ pgx.Tx) error {
		if err := q.LockVulnData(ctx); err != nil {
			return err
		}
		if err := q.DeleteKEVEntries(ctx); err != nil {
			return err
		}
		if _, err := q.InsertKEVEntries(ctx, rows); err != nil {
			return err
		}
		if changed, err = q.ApplyKEV(ctx); err != nil {
			return err
		}
		if changed > 0 {
			if err := q.RecountVulnerabilities(ctx, nil); err != nil {
				return err
			}
		}
		return q.RecordKEVUpdated(ctx, s.now())
	})
	if err != nil {
		return false, err
	}
	s.Log.Info("known exploited vulnerabilities updated", "entries", len(rows), "records_changed", changed)
	return true, nil
}
