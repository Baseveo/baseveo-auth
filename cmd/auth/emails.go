package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/baseveo/baseveo-auth/internal/config"
	"github.com/baseveo/baseveo-auth/internal/mailqueue"
	"github.com/baseveo/baseveo-auth/internal/postgres"
)

const emailsUsage = "usage: auth emails status"

// runEmails runs "auth emails status", which prints how many emails stand at each status and how
// long the oldest one has waited, without any address. It reads the service's own configuration
// and changes nothing.
func runEmails(arguments []string) error {
	if len(arguments) != 1 || arguments[0] != "status" {
		return errors.New(emailsUsage)
	}
	settings, err := config.Load(os.LookupEnv)
	if err != nil {
		return fmt.Errorf("load configuration: %w", err)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	pool, err := pgxpool.New(ctx, settings.DatabaseURL)
	if err != nil {
		return fmt.Errorf("create database pool: %w", err)
	}
	defer pool.Close()
	statistics, err := postgres.NewStore(pool).EmailStatistics(ctx)
	if err != nil {
		return err
	}
	return mailqueue.WriteStatus(os.Stdout, statistics, time.Now())
}
