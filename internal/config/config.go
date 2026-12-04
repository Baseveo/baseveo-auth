// Package config reads the auth service settings from environment variables.
package config

import (
	"errors"
	"fmt"
	"time"
)

// minimumSecretBytes matches the HS256 output size: a shorter secret weakens the signature.
const minimumSecretBytes = 32

// Config holds the auth service settings.
type Config struct {
	Port                 string
	DatabaseURL          string
	JWTSecret            []byte
	JWTIssuer            string
	AccessTokenLifetime  time.Duration
	RefreshTokenLifetime time.Duration
}

// Load reads the settings through lookup (os.LookupEnv in production) and reports every
// problem at once, so a misconfigured deployment is fixed in one pass.
func Load(lookup func(string) (string, bool)) (Config, error) {
	var problems []error

	databaseURL := valueOr(lookup, "DATABASE_URL", "")
	if databaseURL == "" {
		problems = append(problems, errors.New("DATABASE_URL is required"))
	}

	secret := valueOr(lookup, "JWT_SECRET", "")
	if len(secret) < minimumSecretBytes {
		problems = append(problems, fmt.Errorf("JWT_SECRET must be at least %d bytes", minimumSecretBytes))
	}

	accessTokenLifetime, err := durationOr(lookup, "ACCESS_TOKEN_LIFETIME", 15*time.Minute)
	if err != nil {
		problems = append(problems, err)
	}
	refreshTokenLifetime, err := durationOr(lookup, "REFRESH_TOKEN_LIFETIME", 30*24*time.Hour)
	if err != nil {
		problems = append(problems, err)
	}

	if len(problems) > 0 {
		return Config{}, errors.Join(problems...)
	}

	return Config{
		Port:                 valueOr(lookup, "PORT", "8001"),
		DatabaseURL:          databaseURL,
		JWTSecret:            []byte(secret),
		JWTIssuer:            valueOr(lookup, "JWT_ISSUER", "baseforge-auth"),
		AccessTokenLifetime:  accessTokenLifetime,
		RefreshTokenLifetime: refreshTokenLifetime,
	}, nil
}

func valueOr(lookup func(string) (string, bool), name, fallback string) string {
	if value, found := lookup(name); found && value != "" {
		return value
	}
	return fallback
}

func durationOr(lookup func(string) (string, bool), name string, fallback time.Duration) (time.Duration, error) {
	value := valueOr(lookup, name, "")
	if value == "" {
		return fallback, nil
	}
	duration, err := time.ParseDuration(value)
	if err != nil {
		return 0, fmt.Errorf("%s: %w", name, err)
	}
	if duration <= 0 {
		return 0, fmt.Errorf("%s must be positive", name)
	}
	return duration, nil
}
