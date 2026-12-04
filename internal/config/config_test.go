package config_test

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/marcforlacroix/baseforge-auth/internal/config"
)

const validSecret = "a-secret-that-is-at-least-32-bytes-long"

func environment(values map[string]string) func(string) (string, bool) {
	return func(name string) (string, bool) {
		value, found := values[name]
		return value, found
	}
}

func TestLoadAppliesDefaults(t *testing.T) {
	lookup := environment(map[string]string{"DATABASE_URL": "postgres://localhost/baseforge", "JWT_SECRET": validSecret})

	settings, err := config.Load(lookup)

	require.NoError(t, err)
	assert.Equal(t, config.Config{
		Port:                 "8001",
		DatabaseURL:          "postgres://localhost/baseforge",
		JWTSecret:            []byte(validSecret),
		JWTIssuer:            "baseforge-auth",
		AccessTokenLifetime:  15 * time.Minute,
		RefreshTokenLifetime: 30 * 24 * time.Hour,
	}, settings)
}

func TestLoadReadsOverrides(t *testing.T) {
	lookup := environment(map[string]string{
		"DATABASE_URL":           "postgres://localhost/baseforge",
		"JWT_SECRET":             validSecret,
		"PORT":                   "9001",
		"JWT_ISSUER":             "custom",
		"ACCESS_TOKEN_LIFETIME":  "5m",
		"REFRESH_TOKEN_LIFETIME": "48h",
	})

	settings, err := config.Load(lookup)

	require.NoError(t, err)
	assert.Equal(t, "9001", settings.Port)
	assert.Equal(t, "custom", settings.JWTIssuer)
	assert.Equal(t, 5*time.Minute, settings.AccessTokenLifetime)
	assert.Equal(t, 48*time.Hour, settings.RefreshTokenLifetime)
}

func TestLoadReportsEveryProblem(t *testing.T) {
	tests := []struct {
		name            string
		values          map[string]string
		expectedProblem string
	}{
		{name: "missing database URL", values: map[string]string{"JWT_SECRET": validSecret}, expectedProblem: "DATABASE_URL is required"},
		{name: "short secret", values: map[string]string{"DATABASE_URL": "postgres://x", "JWT_SECRET": "short"}, expectedProblem: "JWT_SECRET must be at least 32 bytes"},
		{name: "unparsable lifetime", values: map[string]string{"DATABASE_URL": "postgres://x", "JWT_SECRET": validSecret, "ACCESS_TOKEN_LIFETIME": "soon"}, expectedProblem: "ACCESS_TOKEN_LIFETIME"},
		{name: "negative lifetime", values: map[string]string{"DATABASE_URL": "postgres://x", "JWT_SECRET": validSecret, "REFRESH_TOKEN_LIFETIME": "-1h"}, expectedProblem: "REFRESH_TOKEN_LIFETIME must be positive"},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			_, err := config.Load(environment(test.values))

			require.ErrorContains(t, err, test.expectedProblem)
		})
	}
}
