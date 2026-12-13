package db_test

import (
	"context"
	"io"
	"log/slog"
	"os"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/join-way/daemon/server/internal/auth"
	"github.com/join-way/daemon/server/internal/db"
	"github.com/join-way/daemon/server/internal/dbtest"
)

const pythonEraToken = "dmn_agt_python-era-fixture-token"

func pythonDatabase(t *testing.T) *pgxpool.Pool {
	t.Helper()
	fixture, err := os.ReadFile("testdata/python-" + db.AlembicHead + ".sql")
	if err != nil {
		t.Fatal(err)
	}
	pool := dbtest.EmptyPool(t)
	if _, err := pool.Exec(context.Background(), string(fixture)); err != nil {
		t.Fatalf("load fixture: %v", err)
	}
	return pool
}

func migrateUp(t *testing.T, pool *pgxpool.Pool) error {
	t.Helper()
	m, err := db.NewMigrator(pool)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = m.Close() }()
	return m.Up(context.Background(), slog.New(slog.NewTextHandler(io.Discard, nil)))
}

// schemaShape lists what differs between the two servers' schemas: column
// types and defaults, and constraints by name and definition.
func schemaShape(t *testing.T, pool *pgxpool.Pool) string {
	t.Helper()
	rows, err := pool.Query(context.Background(), `
		SELECT format('%s.%s %s default=%s null=%s', c.table_name, c.column_name, c.data_type,
		              coalesce(c.column_default, '-'), c.is_nullable)
		FROM information_schema.columns c
		WHERE c.table_schema = current_schema() AND c.table_name NOT LIKE 'river%'
		UNION ALL
		SELECT format('%s %s %s', r.relname, k.conname, pg_get_constraintdef(k.oid))
		FROM pg_constraint k JOIN pg_class r ON r.oid = k.conrelid
		WHERE r.relnamespace = current_schema()::regnamespace AND r.relname NOT LIKE 'river%'
		UNION ALL
		SELECT format('%s %s', tablename, indexdef) FROM pg_indexes
		WHERE schemaname = current_schema() AND tablename NOT LIKE 'river%'
		ORDER BY 1`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var lines []string
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			t.Fatal(err)
		}
		lines = append(lines, s)
	}
	// Index definitions name the schema; drop it so two schemas compare.
	out := strings.Join(lines, "\n")
	var schema string
	_ = pool.QueryRow(context.Background(), "SELECT current_schema()").Scan(&schema)
	return strings.ReplaceAll(out, schema+".", "")
}

// Upgrading from the Python server must keep every agent's identity: same
// token hashes, no re-enrollment. The schema must end up exactly as a fresh
// install, so later migrations apply to both alike.
func TestAdoptPythonDatabase(t *testing.T) {
	ctx := context.Background()
	pool := pythonDatabase(t)
	if err := migrateUp(t, pool); err != nil {
		t.Fatal(err)
	}

	if got, want := schemaShape(t, pool), schemaShape(t, dbtest.Pool(t)); got != want {
		t.Fatalf("adopted schema differs from a fresh one:\n--- adopted\n%s\n--- fresh\n%s", got, want)
	}

	q := db.New(pool)
	agent, err := q.GetAgentByTokenHash(ctx, auth.HashToken(pythonEraToken))
	if err != nil {
		t.Fatalf("the Python-era agent token no longer resolves: %v", err)
	}
	if agent.ID.String() != "7ca16e40-8788-4fc1-a57f-766ab0853de6" {
		t.Fatalf("agent %+v", agent)
	}
	var checks, alerts, notes, heartbeats int
	if err := pool.QueryRow(ctx, `SELECT (SELECT count(*) FROM checks), (SELECT count(*) FROM alerts),
		(SELECT count(*) FROM notifications), (SELECT count(*) FROM heartbeats)`).Scan(&checks, &alerts, &notes, &heartbeats); err != nil {
		t.Fatal(err)
	}
	if checks != 1 || alerts != 1 || notes != 1 || heartbeats != 1 {
		t.Fatalf("data lost: checks %d alerts %d notifications %d heartbeats %d", checks, alerts, notes, heartbeats)
	}
	var leftovers int
	_ = pool.QueryRow(ctx, `SELECT count(*) FROM information_schema.tables WHERE table_schema = current_schema()
		AND table_name IN ('alembic_version', 'scheduled_jobs')`).Scan(&leftovers)
	if leftovers != 0 {
		t.Fatal("Python-only tables were kept")
	}

	// New rows get server-side defaults that the Python schema did not have.
	if _, err := q.CreateCheck(ctx, db.CreateCheckParams{Name: "New", Url: "https://example.com/", IntervalSeconds: 60}); err != nil {
		t.Fatal(err)
	}
	// Running again is a no-op.
	if err := migrateUp(t, pool); err != nil {
		t.Fatal(err)
	}
}

func TestAdoptRefusesOlderPythonRevision(t *testing.T) {
	ctx := context.Background()
	pool := pythonDatabase(t)
	if _, err := pool.Exec(ctx, "UPDATE alembic_version SET version_num = '49181496ea8a'"); err != nil {
		t.Fatal(err)
	}
	err := migrateUp(t, pool)
	if err == nil || !strings.Contains(err.Error(), "49181496ea8a") {
		t.Fatalf("err = %v", err)
	}
	var untouched bool
	_ = pool.QueryRow(ctx, "SELECT to_regclass('scheduled_jobs') IS NOT NULL AND to_regclass('goose_db_version') IS NULL").Scan(&untouched)
	if !untouched {
		t.Fatal("a refused adoption must leave the database as it was")
	}
}
