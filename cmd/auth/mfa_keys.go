package main

import (
	"context"
	"crypto/rand"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/baseveo/baseveo-auth/internal/config"
	"github.com/baseveo/baseveo-auth/internal/mfakeys"
	"github.com/baseveo/baseveo-auth/internal/postgres"
)

// defaultRotationBatch keeps each batch short: verifications of the same factors wait for its
// row locks only one statement at a time.
const defaultRotationBatch = 500

const mfaKeysUsage = `usage: auth mfa-keys status
       auth mfa-keys rotate [-batch-size N]`

// runMFAKeys runs "auth mfa-keys status", which counts what each key protects, and "auth
// mfa-keys rotate", which reseals every TOTP secret under MFA_ENCRYPTION_KEY_ID. Both read the
// service's own configuration.
func runMFAKeys(arguments []string) error {
	if len(arguments) == 0 {
		return errors.New(mfaKeysUsage)
	}
	command := arguments[0]
	flags := flag.NewFlagSet("auth mfa-keys "+command, flag.ContinueOnError)
	batchSize := flags.Int("batch-size", defaultRotationBatch, "factors resealed per batch")
	if err := flags.Parse(arguments[1:]); err != nil {
		return err
	}
	if (command != "status" && command != "rotate") || flags.NArg() > 0 || *batchSize < 1 {
		return errors.New(mfaKeysUsage)
	}

	settings, err := config.Load(os.LookupEnv)
	if err != nil {
		return fmt.Errorf("load configuration: %w", err)
	}
	if settings.MFAKeys == nil {
		return errors.New("no MFA key is configured: set MFA_ENCRYPTION_KEY or MFA_ENCRYPTION_KEYS")
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	pool, err := pgxpool.New(ctx, settings.DatabaseURL)
	if err != nil {
		return fmt.Errorf("create database pool: %w", err)
	}
	defer pool.Close()
	// The key_id columns come with the service's migrations.
	if err := postgres.Migrate(ctx, pool); err != nil {
		return fmt.Errorf("migrate database: %w", err)
	}
	store := postgres.NewStore(pool)

	if command == "status" {
		usage, err := mfakeys.Status(ctx, store)
		if err != nil {
			return err
		}
		return mfakeys.WriteStatus(os.Stdout, usage, settings.MFAKeys)
	}
	report, err := mfakeys.Rotate(ctx, store, settings.MFAKeys, rand.Reader, *batchSize, slog.Default())
	if err != nil {
		return err
	}
	_, err = fmt.Printf("Resealed %d factors under %s, %d changed meanwhile.\n", report.Resealed, settings.MFAKeys.WriterID(), report.Changed)
	return err
}
