package postgres

import (
	"context"
	"embed"
	"fmt"
	"io/fs"
	"path"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

//go:embed migrations/*.sql
var migrationFiles embed.FS

// migrationLockKey serialises migrations when several auth replicas start at the same time.
const migrationLockKey = 7_301_412_001

// Migrate applies, in file-name order, every migration not yet recorded in auth.schema_migrations.
// All pending migrations run in one transaction: either all apply or none do.
func Migrate(ctx context.Context, pool *pgxpool.Pool) error {
	entries, err := fs.ReadDir(migrationFiles, "migrations")
	if err != nil {
		return fmt.Errorf("list migrations: %w", err)
	}

	return pgx.BeginFunc(ctx, pool, func(transaction pgx.Tx) error {
		if _, err := transaction.Exec(ctx, "SELECT pg_advisory_xact_lock($1)", migrationLockKey); err != nil {
			return fmt.Errorf("take migration lock: %w", err)
		}
		if _, err := transaction.Exec(ctx, `
			CREATE SCHEMA IF NOT EXISTS auth;
			CREATE TABLE IF NOT EXISTS auth.schema_migrations (
				version text PRIMARY KEY,
				applied_at timestamptz NOT NULL DEFAULT now()
			)`); err != nil {
			return fmt.Errorf("create migrations table: %w", err)
		}

		for _, entry := range entries {
			if err := applyMigration(ctx, transaction, entry.Name()); err != nil {
				return err
			}
		}
		return nil
	})
}

func applyMigration(ctx context.Context, transaction pgx.Tx, version string) error {
	var applied bool
	if err := transaction.QueryRow(ctx,
		"SELECT EXISTS (SELECT 1 FROM auth.schema_migrations WHERE version = $1)", version,
	).Scan(&applied); err != nil {
		return fmt.Errorf("check migration %s: %w", version, err)
	}
	if applied {
		return nil
	}

	statements, err := migrationFiles.ReadFile(path.Join("migrations", version))
	if err != nil {
		return fmt.Errorf("read migration %s: %w", version, err)
	}
	// Exec without arguments uses the simple protocol, which accepts several statements.
	if _, err := transaction.Exec(ctx, string(statements)); err != nil {
		return fmt.Errorf("apply migration %s: %w", version, err)
	}
	if _, err := transaction.Exec(ctx, "INSERT INTO auth.schema_migrations (version) VALUES ($1)", version); err != nil {
		return fmt.Errorf("record migration %s: %w", version, err)
	}
	return nil
}
