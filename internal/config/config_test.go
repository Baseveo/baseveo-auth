package config_test

import (
	"maps"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/baseveo/baseveo-auth/internal/config"
)

const (
	validSecret        = "a-secret-that-is-at-least-32-bytes-long"
	validGatewaySecret = "a-gateway-secret-of-at-least-32-bytes"
)

func environment(values map[string]string) func(string) (string, bool) {
	return func(name string) (string, bool) {
		value, found := values[name]
		return value, found
	}
}

func TestLoadAppliesDefaults(t *testing.T) {
	lookup := environment(map[string]string{"DATABASE_URL": "postgres://localhost/baseveo", "JWT_SECRET": validSecret, "GATEWAY_SECRET": validGatewaySecret})

	settings, err := config.Load(lookup)

	require.NoError(t, err)
	assert.Equal(t, config.Config{
		Port:                 "8001",
		DatabaseURL:          "postgres://localhost/baseveo",
		JWTSecret:            []byte(validSecret),
		GatewaySecret:        validGatewaySecret,
		JWTIssuer:            "baseveo-auth",
		AccessTokenLifetime:  15 * time.Minute,
		RefreshTokenLifetime: 30 * 24 * time.Hour,
	}, settings)
}

func TestLoadReadsOverrides(t *testing.T) {
	lookup := environment(map[string]string{
		"DATABASE_URL":           "postgres://localhost/baseveo",
		"JWT_SECRET":             validSecret,
		"GATEWAY_SECRET":         validGatewaySecret,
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
		{name: "missing database URL", values: map[string]string{"JWT_SECRET": validSecret, "GATEWAY_SECRET": validGatewaySecret}, expectedProblem: "DATABASE_URL is required"},
		{name: "short secret", values: map[string]string{"DATABASE_URL": "postgres://x", "JWT_SECRET": "short"}, expectedProblem: "JWT_SECRET must be at least 32 bytes"},
		{name: "missing gateway secret", values: map[string]string{"DATABASE_URL": "postgres://x", "JWT_SECRET": validSecret}, expectedProblem: "GATEWAY_SECRET must be at least 32 bytes"},
		{name: "short gateway secret", values: map[string]string{"DATABASE_URL": "postgres://x", "JWT_SECRET": validSecret, "GATEWAY_SECRET": "short"}, expectedProblem: "GATEWAY_SECRET must be at least 32 bytes"},
		{name: "unparsable lifetime", values: map[string]string{"DATABASE_URL": "postgres://x", "JWT_SECRET": validSecret, "GATEWAY_SECRET": validGatewaySecret, "ACCESS_TOKEN_LIFETIME": "soon"}, expectedProblem: "ACCESS_TOKEN_LIFETIME"},
		{name: "negative lifetime", values: map[string]string{"DATABASE_URL": "postgres://x", "JWT_SECRET": validSecret, "GATEWAY_SECRET": validGatewaySecret, "REFRESH_TOKEN_LIFETIME": "-1h"}, expectedProblem: "REFRESH_TOKEN_LIFETIME must be positive"},
		{name: "confirmation required without SMTP", values: map[string]string{"DATABASE_URL": "postgres://x", "JWT_SECRET": validSecret, "GATEWAY_SECRET": validGatewaySecret, "EMAIL_CONFIRMATION_REQUIRED": "true"}, expectedProblem: "EMAIL_CONFIRMATION_REQUIRED needs SMTP_HOST"},
		{name: "unparsable confirmation flag", values: map[string]string{"DATABASE_URL": "postgres://x", "JWT_SECRET": validSecret, "GATEWAY_SECRET": validGatewaySecret, "EMAIL_CONFIRMATION_REQUIRED": "maybe"}, expectedProblem: "EMAIL_CONFIRMATION_REQUIRED must be true or false"},
		{name: "SMTP without sender", values: withEmail(map[string]string{"SMTP_SENDER": ""}), expectedProblem: "SMTP_SENDER must be an email address"},
		{name: "SMTP without site URL", values: withEmail(map[string]string{"SITE_URL": ""}), expectedProblem: "SITE_URL must be an absolute http or https URL"},
		{name: "relative site URL", values: withEmail(map[string]string{"SITE_URL": "/auth/callback"}), expectedProblem: "SITE_URL must be an absolute http or https URL"},
		{name: "invalid SMTP port", values: withEmail(map[string]string{"SMTP_PORT": "smtp"}), expectedProblem: "SMTP_PORT must be a port number"},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			_, err := config.Load(environment(test.values))

			require.ErrorContains(t, err, test.expectedProblem)
		})
	}
}

// withEmail returns a valid configuration with SMTP set, changed by overrides.
func withEmail(overrides map[string]string) map[string]string {
	values := map[string]string{
		"DATABASE_URL":   "postgres://localhost/baseveo",
		"JWT_SECRET":     validSecret,
		"GATEWAY_SECRET": validGatewaySecret,
		"SMTP_HOST":      "smtp.example.com",
		"SMTP_SENDER":    "Baseveo <no-reply@example.com>",
		"SITE_URL":       "https://app.example.com/auth/callback",
	}
	maps.Copy(values, overrides)
	return values
}

func TestLoadLeavesEmailOffWithoutSMTPHost(t *testing.T) {
	lookup := environment(map[string]string{"DATABASE_URL": "postgres://localhost/baseveo", "JWT_SECRET": validSecret, "GATEWAY_SECRET": validGatewaySecret})

	settings, err := config.Load(lookup)

	require.NoError(t, err)
	assert.Nil(t, settings.Email)
}

func TestLoadReadsTheEmailSettings(t *testing.T) {
	lookup := environment(withEmail(map[string]string{
		"SMTP_USERNAME":               "apikey",
		"SMTP_PASSWORD":               "smtp-password",
		"EMAIL_CONFIRMATION_REQUIRED": "true",
	}))

	settings, err := config.Load(lookup)

	require.NoError(t, err)
	require.NotNil(t, settings.Email)
	assert.Equal(t, "smtp.example.com", settings.Email.SMTP.Host)
	assert.Equal(t, "587", settings.Email.SMTP.Port)
	assert.Equal(t, "apikey", settings.Email.SMTP.Username)
	assert.Equal(t, "smtp-password", settings.Email.SMTP.Password)
	assert.Equal(t, "no-reply@example.com", settings.Email.SMTP.Sender.Address)
	assert.Equal(t, "https://app.example.com/auth/callback", settings.Email.SiteURL.String())
	assert.True(t, settings.Email.ConfirmationRequired)
}
