// Command auth runs the Baseforge auth service.
package main

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/marcforlacroix/baseforge-auth/internal/accesstoken"
	"github.com/marcforlacroix/baseforge-auth/internal/account"
	"github.com/marcforlacroix/baseforge-auth/internal/config"
	"github.com/marcforlacroix/baseforge-auth/internal/health"
	"github.com/marcforlacroix/baseforge-auth/internal/password"
	"github.com/marcforlacroix/baseforge-auth/internal/postgres"
)

const (
	readHeaderTimeout = 5 * time.Second
	shutdownTimeout   = 10 * time.Second
)

func main() {
	if err := run(); err != nil {
		slog.Error("service stopped", "error", err)
		os.Exit(1)
	}
}

func run() error {
	settings, err := config.Load(os.LookupEnv)
	if err != nil {
		return fmt.Errorf("load configuration: %w", err)
	}

	signalContext, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	pool, err := pgxpool.New(signalContext, settings.DatabaseURL)
	if err != nil {
		return fmt.Errorf("create database pool: %w", err)
	}
	defer pool.Close()
	if err := pool.Ping(signalContext); err != nil {
		return fmt.Errorf("reach database: %w", err)
	}
	if err := postgres.Migrate(signalContext, pool); err != nil {
		return fmt.Errorf("migrate database: %w", err)
	}

	accessTokens := accesstoken.NewIssuer(settings.JWTSecret, settings.JWTIssuer, settings.AccessTokenLifetime, time.Now)
	service, err := account.NewService(account.Dependencies{
		Store:                postgres.NewStore(pool),
		PasswordHasher:       password.NewHasher(password.RecommendedParameters, rand.Reader),
		AccessTokens:         accessTokens,
		RefreshTokenLifetime: settings.RefreshTokenLifetime,
		Now:                  time.Now,
		Random:               rand.Reader,
	})
	if err != nil {
		return fmt.Errorf("create account service: %w", err)
	}

	router := http.NewServeMux()
	router.Handle("GET /healthz", health.NewHandler("auth"))
	account.NewHandler(service, accessTokens).Register(router)

	address := ":" + settings.Port
	server := &http.Server{
		Addr:              address,
		Handler:           router,
		ReadHeaderTimeout: readHeaderTimeout,
	}

	serverErrors := make(chan error, 1)
	go func() {
		slog.Info("listening", "address", address)
		serverErrors <- server.ListenAndServe()
	}()

	select {
	case err := <-serverErrors:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	case <-signalContext.Done():
	}

	// A fresh context: the signal context is already cancelled at this point.
	shutdownContext, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
	defer cancel()
	return server.Shutdown(shutdownContext)
}
