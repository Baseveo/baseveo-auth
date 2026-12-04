package postgres

import (
	"context"
	"embed"
	"fmt"
	"io/fs"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/baseveo/baseveo-go/migrate"
)

//go:embed migrations/*.sql
var migrationFiles embed.FS

// Migrate applies, in file-name order, every migration not yet recorded in auth.schema_migrations.
// All pending migrations run in one transaction: either all apply or none do.
func Migrate(ctx context.Context, pool *pgxpool.Pool) error {
	files, err := fs.Sub(migrationFiles, "migrations")
	if err != nil {
		return fmt.Errorf("open migrations: %w", err)
	}
	return migrate.Run(ctx, pool, migrate.Plan{
		Schema: "auth",
		Files:  files,
	})
}
