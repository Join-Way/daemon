// Package dbtest gives each test its own PostgreSQL schema with every
// migration applied, so database tests can run in parallel.
//
// Tests run against real PostgreSQL only (TEST_DATABASE_URL). Without it they
// are skipped with a message, except when DAEMON_REQUIRE_DB=1 (CI), where a
// missing database fails the test instead.
package dbtest

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"io"
	"log/slog"
	"os"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/join-way/daemon/server/internal/db"
)

// URL returns TEST_DATABASE_URL, or skips (or fails in CI) without it.
func URL(t testing.TB) string {
	t.Helper()
	url := os.Getenv("TEST_DATABASE_URL")
	if url == "" {
		if os.Getenv("DAEMON_REQUIRE_DB") == "1" {
			t.Fatal("TEST_DATABASE_URL must be set when DAEMON_REQUIRE_DB=1")
		}
		t.Skip("TEST_DATABASE_URL not set; skipping PostgreSQL test")
	}
	return url
}

// Pool returns a pool whose search_path is a fresh, fully migrated schema.
// The schema is dropped when the test ends.
func Pool(t testing.TB) *pgxpool.Pool {
	t.Helper()
	pool := emptyPool(t)
	m, err := db.NewMigrator(pool)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = m.Close() }()
	if err := m.Up(context.Background(), slog.New(slog.NewTextHandler(io.Discard, nil))); err != nil {
		t.Fatal(err)
	}
	return pool
}

// emptyPool creates the schema and a pool bound to it, without tables.
func emptyPool(t testing.TB) *pgxpool.Pool {
	t.Helper()
	ctx := context.Background()
	url := URL(t)

	b := make([]byte, 6)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	schema := "test_" + hex.EncodeToString(b)

	admin, err := pgx.Connect(ctx, url)
	if err != nil {
		t.Fatalf("connect to TEST_DATABASE_URL: %v", err)
	}
	defer func() { _ = admin.Close(ctx) }()
	if _, err := admin.Exec(ctx, "CREATE SCHEMA "+schema); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		c, err := pgx.Connect(context.Background(), url)
		if err != nil {
			return
		}
		defer func() { _ = c.Close(context.Background()) }()
		_, _ = c.Exec(context.Background(), "DROP SCHEMA "+schema+" CASCADE")
	})

	cfg, err := pgxpool.ParseConfig(url)
	if err != nil {
		t.Fatal(err)
	}
	cfg.ConnConfig.RuntimeParams["search_path"] = schema
	cfg.MaxConns = 8
	pool, err := db.OpenConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	return pool
}
