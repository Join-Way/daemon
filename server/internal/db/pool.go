package db

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/pressly/goose/v3"
	"github.com/riverqueue/river/riverdriver/riverpgxv5"
	"github.com/riverqueue/river/rivermigrate"

	"github.com/join-way/daemon/server/internal/db/migrations"
)

// Open connects to PostgreSQL and checks the connection.
func Open(ctx context.Context, url string) (*pgxpool.Pool, error) {
	cfg, err := pgxpool.ParseConfig(url)
	if err != nil {
		return nil, fmt.Errorf("DAEMON_DATABASE_URL: %w", err)
	}
	return OpenConfig(ctx, cfg)
}

// OpenConfig is Open for an already parsed configuration (tests set search_path).
func OpenConfig(ctx context.Context, cfg *pgxpool.Config) (*pgxpool.Pool, error) {
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return nil, err
	}
	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		return nil, fmt.Errorf("connect to PostgreSQL: %w", err)
	}
	return pool, nil
}

// Migrator runs the schema migrations (goose) and River's own migrations.
type Migrator struct {
	pool  *pgxpool.Pool
	sqlDB *sql.DB
	goose *goose.Provider
}

// NewMigrator prepares migrations for pool. Close it when done.
func NewMigrator(pool *pgxpool.Pool) (*Migrator, error) {
	sqlDB := stdlib.OpenDBFromPool(pool)
	fsys, err := fs.Sub(migrations.FS, ".")
	if err != nil {
		return nil, err
	}
	p, err := goose.NewProvider(goose.DialectPostgres, sqlDB, fsys)
	if err != nil {
		_ = sqlDB.Close()
		return nil, err
	}
	return &Migrator{pool: pool, sqlDB: sqlDB, goose: p}, nil
}

// Close releases the database/sql handle used by goose.
func (m *Migrator) Close() error { return m.sqlDB.Close() }

// Up applies every pending schema migration, then River's. A database left
// by the Python server is adopted first (see adoptAlembic).
func (m *Migrator) Up(ctx context.Context, log *slog.Logger) error {
	adopted, err := m.adoptAlembic(ctx)
	if err != nil {
		return fmt.Errorf("schema migrations: %w", err)
	}
	if adopted {
		log.Info("adopted the database of the Python server", "alembic_revision", AlembicHead)
	}
	results, err := m.goose.Up(ctx)
	for _, r := range results {
		log.Info("migration applied", "version", r.Source.Version, "file", r.Source.Path, "took", r.Duration)
	}
	if err != nil {
		return fmt.Errorf("schema migrations: %w", err)
	}
	rm, err := rivermigrate.New(riverpgxv5.New(m.pool), nil)
	if err != nil {
		return fmt.Errorf("job queue migrations: %w", err)
	}
	if _, err := rm.Migrate(ctx, rivermigrate.DirectionUp, nil); err != nil {
		return fmt.Errorf("job queue migrations: %w", err)
	}
	return nil
}

// Down rolls back the latest schema migration.
func (m *Migrator) Down(ctx context.Context) error {
	_, err := m.goose.Down(ctx)
	if errors.Is(err, goose.ErrNoNextVersion) {
		return nil
	}
	return err
}

// Reset rolls back every schema migration. River's tables are left alone.
func (m *Migrator) Reset(ctx context.Context) error {
	_, err := m.goose.DownTo(ctx, 0)
	return err
}

// Status lists schema migrations and whether each is applied.
func (m *Migrator) Status(ctx context.Context) ([]*goose.MigrationStatus, error) {
	return m.goose.Status(ctx)
}

// InTx runs fn in a transaction and commits it if fn returns nil.
func InTx(ctx context.Context, pool *pgxpool.Pool, fn func(q *Queries, tx pgx.Tx) error) error {
	return pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
		return fn(New(tx), tx)
	})
}
