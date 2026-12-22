package db_test

import (
	"context"
	"io"
	"log/slog"
	"testing"

	"github.com/join-way/daemon/server/internal/db"
	"github.com/join-way/daemon/server/internal/dbtest"
)

// Every migration must apply, roll back completely and apply again.
func TestMigrationsUpDownUp(t *testing.T) {
	ctx := context.Background()
	pool := dbtest.Pool(t) // already migrated up
	m, err := db.NewMigrator(pool)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = m.Close() }()

	if err := m.Reset(ctx); err != nil {
		t.Fatalf("down: %v", err)
	}
	var tables int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM information_schema.tables
		WHERE table_schema = current_schema() AND table_name IN ('agents', 'heartbeats', 'checks', 'alerts',
			'vulnerability_records', 'agent_vulnerabilities', 'kev_entries', 'kev_feed')`).Scan(&tables); err != nil {
		t.Fatal(err)
	}
	if tables != 0 {
		t.Fatalf("%d tables left after rolling back every migration", tables)
	}
	if err := m.Up(ctx, slog.New(slog.NewTextHandler(io.Discard, nil))); err != nil {
		t.Fatalf("up again: %v", err)
	}
}
