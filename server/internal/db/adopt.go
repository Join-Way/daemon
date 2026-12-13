package db

import (
	"context"
	"database/sql"
	"errors"
	"fmt"

	"github.com/pressly/goose/v3"
	"github.com/pressly/goose/v3/database"
)

// AlembicHead is the last migration of the Python server, which this Go
// server replaced. A database at this revision is adopted in place.
const AlembicHead = "176bdbe6788b"

// adoptAlembicSQL turns the schema the Python server left behind into exactly
// the schema of 00001_init.sql. Tables, columns, indexes and data are already
// the same; only defaults, CHECK constraints, constraint names, the token_hash
// type and the old scheduler table differ.
const adoptAlembicSQL = `
ALTER TABLE agents
    ALTER COLUMN id SET DEFAULT gen_random_uuid(),
    ALTER COLUMN token_hash TYPE char(64);
ALTER TABLE agents RENAME CONSTRAINT pk_agents TO agents_pkey;

ALTER TABLE heartbeats RENAME CONSTRAINT pk_heartbeats TO heartbeats_pkey;
ALTER TABLE heartbeats RENAME CONSTRAINT fk_heartbeats_agent_id_agents TO heartbeats_agent_id_fkey;

ALTER TABLE inventory_events
    ADD CONSTRAINT inventory_events_action_check CHECK (action IN ('added', 'removed', 'changed'));
ALTER TABLE inventory_events RENAME CONSTRAINT pk_inventory_events TO inventory_events_pkey;
ALTER TABLE inventory_events RENAME CONSTRAINT fk_inventory_events_agent_id_agents TO inventory_events_agent_id_fkey;

ALTER TABLE checks
    ALTER COLUMN id SET DEFAULT gen_random_uuid(),
    ALTER COLUMN status SET DEFAULT 'pending',
    ALTER COLUMN consecutive_failures SET DEFAULT 0,
    ADD CONSTRAINT checks_interval_seconds_check CHECK (interval_seconds BETWEEN 30 AND 3600),
    ADD CONSTRAINT checks_status_check CHECK (status IN ('pending', 'up', 'down'));
ALTER TABLE checks RENAME CONSTRAINT pk_checks TO checks_pkey;

ALTER TABLE check_results RENAME CONSTRAINT pk_check_results TO check_results_pkey;
ALTER TABLE check_results RENAME CONSTRAINT fk_check_results_check_id_checks TO check_results_check_id_fkey;

ALTER TABLE alerts
    ALTER COLUMN details SET DEFAULT '{}',
    ADD CONSTRAINT alerts_severity_check CHECK (severity IN ('warning', 'critical'));
ALTER TABLE alerts RENAME CONSTRAINT pk_alerts TO alerts_pkey;

ALTER TABLE notifications
    ALTER COLUMN attempts SET DEFAULT 0,
    ALTER COLUMN skipped SET DEFAULT false,
    ADD CONSTRAINT notifications_event_check CHECK (event IN ('opened', 'escalated', 'resolved'));
ALTER TABLE notifications RENAME CONSTRAINT pk_notifications TO notifications_pkey;
ALTER TABLE notifications RENAME CONSTRAINT fk_notifications_alert_id_alerts TO notifications_alert_id_fkey;

-- River replaces the Python scheduler.
DROP TABLE scheduled_jobs;
DROP TABLE alembic_version;
`

// adoptAlembic converts a database created by the Python server, so existing
// agents keep their identities (same token hashes) and no data is lost. It
// does nothing on a fresh database or one goose already manages. Everything
// runs in one transaction: it either completes or leaves the database as is.
func (m *Migrator) adoptAlembic(ctx context.Context) (bool, error) {
	var hasAlembic, hasGoose bool
	if err := m.sqlDB.QueryRowContext(ctx,
		`SELECT to_regclass('alembic_version') IS NOT NULL, to_regclass('goose_db_version') IS NOT NULL`,
	).Scan(&hasAlembic, &hasGoose); err != nil {
		return false, err
	}
	if !hasAlembic {
		return false, nil
	}
	if hasGoose {
		return false, errors.New("both alembic_version and goose_db_version exist; refusing to guess which schema is current")
	}

	tx, err := m.sqlDB.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer func() { _ = tx.Rollback() }()

	var rev string
	if err := tx.QueryRowContext(ctx, `SELECT version_num FROM alembic_version FOR UPDATE`).Scan(&rev); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return false, errors.New("alembic_version is empty; not a database of the Python server")
		}
		return false, err
	}
	if rev != AlembicHead {
		return false, fmt.Errorf("the database is at Python revision %s; run the last Python release once "+
			"to migrate it to %s, then start this server", rev, AlembicHead)
	}
	if _, err := tx.ExecContext(ctx, adoptAlembicSQL); err != nil {
		return false, fmt.Errorf("adopt Python schema: %w", err)
	}

	store, err := database.NewStore(database.DialectPostgres, goose.DefaultTablename)
	if err != nil {
		return false, err
	}
	if err := store.CreateVersionTable(ctx, tx); err != nil {
		return false, err
	}
	// Version 0 is goose's own marker; 1 is 00001_init.sql, which the
	// adopted schema now equals.
	for _, v := range []int64{0, 1} {
		if err := store.Insert(ctx, tx, database.InsertRequest{Version: v}); err != nil {
			return false, err
		}
	}
	return true, tx.Commit()
}
