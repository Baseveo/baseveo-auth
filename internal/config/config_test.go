package config_test

import (
	"maps"
	"math/rand/v2"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/baseveo/baseveo-auth/internal/config"
	"github.com/baseveo/baseveo-auth/internal/oauth"
	basetoken "github.com/baseveo/baseveo-go/accesstoken"
)

const validGatewaySecret = "a-gateway-secret-of-at-least-32-bytes"

// validSigningKey and previousPublicKey are fixed keys, so every test reads the same values.
var (
	validSigningKey   = generatedKey(1).Encode()
	previousPublicKey = generatedKey(2).Public().Encode()
)

func generatedKey(seed byte) *basetoken.PrivateKey {
	key, err := basetoken.GenerateKey(rand.NewChaCha8([32]byte{seed}))
	if err != nil {
		panic(err)
	}
	return key
}

func environment(values map[string]string) func(string) (string, bool) {
	return func(name string) (string, bool) {
		value, found := values[name]
		return value, found
	}
}

func TestLoadAppliesDefaults(t *testing.T) {
	lookup := environment(map[string]string{"DATABASE_URL": "postgres://localhost/baseveo", "JWT_SIGNING_KEY": validSigningKey, "GATEWAY_SECRET": validGatewaySecret})

	settings, err := config.Load(lookup)

	require.NoError(t, err)
	require.NotNil(t, settings.SigningKey)
	assert.Equal(t, validSigningKey, settings.SigningKey.Encode())
	assert.Equal(t, config.Config{
		Port:                 "8001",
		DatabaseURL:          "postgres://localhost/baseveo",
		SigningKey:           settings.SigningKey,
		GatewaySecret:        validGatewaySecret,
		JWTIssuer:            "baseveo-auth",
		AccessTokenLifetime:  15 * time.Minute,
		RefreshTokenLifetime: 30 * 24 * time.Hour,
	}, settings)
}

func TestLoadReadsOverrides(t *testing.T) {
	lookup := environment(map[string]string{
		"DATABASE_URL":           "postgres://localhost/baseveo",
		"JWT_SIGNING_KEY":        validSigningKey,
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
		{name: "missing database URL", values: map[string]string{"JWT_SIGNING_KEY": validSigningKey, "GATEWAY_SECRET": validGatewaySecret}, expectedProblem: "DATABASE_URL is required"},
		{name: "missing signing key", values: map[string]string{"DATABASE_URL": "postgres://x", "GATEWAY_SECRET": validGatewaySecret}, expectedProblem: "JWT_SIGNING_KEY: invalid access token key"},
		{name: "malformed signing key", values: map[string]string{"DATABASE_URL": "postgres://x", "JWT_SIGNING_KEY": "not-a-key", "GATEWAY_SECRET": validGatewaySecret}, expectedProblem: "JWT_SIGNING_KEY: invalid access token key"},
		{name: "malformed public keys", values: map[string]string{"DATABASE_URL": "postgres://x", "JWT_SIGNING_KEY": validSigningKey, "JWT_PUBLIC_KEYS": "not-a-key", "GATEWAY_SECRET": validGatewaySecret}, expectedProblem: "JWT_PUBLIC_KEYS: key 1: invalid access token key"},
		{name: "missing gateway secret", values: map[string]string{"DATABASE_URL": "postgres://x", "JWT_SIGNING_KEY": validSigningKey}, expectedProblem: "GATEWAY_SECRET must be at least 32 bytes"},
		{name: "short gateway secret", values: map[string]string{"DATABASE_URL": "postgres://x", "JWT_SIGNING_KEY": validSigningKey, "GATEWAY_SECRET": "short"}, expectedProblem: "GATEWAY_SECRET must be at least 32 bytes"},
		{name: "unparsable lifetime", values: map[string]string{"DATABASE_URL": "postgres://x", "JWT_SIGNING_KEY": validSigningKey, "GATEWAY_SECRET": validGatewaySecret, "ACCESS_TOKEN_LIFETIME": "soon"}, expectedProblem: "ACCESS_TOKEN_LIFETIME"},
		{name: "negative lifetime", values: map[string]string{"DATABASE_URL": "postgres://x", "JWT_SIGNING_KEY": validSigningKey, "GATEWAY_SECRET": validGatewaySecret, "REFRESH_TOKEN_LIFETIME": "-1h"}, expectedProblem: "REFRESH_TOKEN_LIFETIME must be positive"},
		{name: "confirmation required without SMTP", values: map[string]string{"DATABASE_URL": "postgres://x", "JWT_SIGNING_KEY": validSigningKey, "GATEWAY_SECRET": validGatewaySecret, "EMAIL_CONFIRMATION_REQUIRED": "true"}, expectedProblem: "EMAIL_CONFIRMATION_REQUIRED needs SMTP_HOST"},
		{name: "unparsable confirmation flag", values: map[string]string{"DATABASE_URL": "postgres://x", "JWT_SIGNING_KEY": validSigningKey, "GATEWAY_SECRET": validGatewaySecret, "EMAIL_CONFIRMATION_REQUIRED": "maybe"}, expectedProblem: "EMAIL_CONFIRMATION_REQUIRED must be true or false"},
		{name: "SMTP without sender", values: withEmail(map[string]string{"SMTP_SENDER": ""}), expectedProblem: "SMTP_SENDER must be an email address"},
		{name: "SMTP without site URL", values: withEmail(map[string]string{"SITE_URL": ""}), expectedProblem: "SITE_URL must be an absolute http or https URL"},
		{name: "relative site URL", values: withEmail(map[string]string{"SITE_URL": "/auth/callback"}), expectedProblem: "SITE_URL must be an absolute http or https URL"},
		{name: "invalid SMTP port", values: withEmail(map[string]string{"SMTP_PORT": "smtp"}), expectedProblem: "SMTP_PORT must be a port number"},
		{name: "OAuth client ID without secret", values: withOAuth(map[string]string{"OAUTH_GITHUB_CLIENT_SECRET": ""}), expectedProblem: "OAUTH_GITHUB_CLIENT_ID and OAUTH_GITHUB_CLIENT_SECRET must be set together"},
		{name: "OAuth without public URL", values: withOAuth(map[string]string{"PUBLIC_URL": ""}), expectedProblem: "PUBLIC_URL must be the gateway's public http or https URL"},
		{name: "OAuth without site URL", values: withOAuth(map[string]string{"SITE_URL": ""}), expectedProblem: "SITE_URL must be an absolute http or https URL"},
		{name: "relative additional redirect URL", values: withOAuth(map[string]string{"ADDITIONAL_REDIRECT_URLS": "https://app.example.com, /mobile"}), expectedProblem: "ADDITIONAL_REDIRECT_URLS must hold absolute http or https URLs"},
		{name: "custom scheme redirect URL", values: withOAuth(map[string]string{"ADDITIONAL_REDIRECT_URLS": "myapp://callback"}), expectedProblem: "ADDITIONAL_REDIRECT_URLS must hold absolute http or https URLs"},
		{name: "short MFA key", values: map[string]string{"DATABASE_URL": "postgres://x", "JWT_SIGNING_KEY": validSigningKey, "GATEWAY_SECRET": validGatewaySecret, "MFA_ENCRYPTION_KEY": "c2hvcnQ="}, expectedProblem: "MFA_ENCRYPTION_KEY: encryption key must be 32 bytes encoded in base64 (generate one with: auth generate-mfa-key)"},
		{name: "unparsable anonymous sign-in flag", values: map[string]string{"DATABASE_URL": "postgres://x", "JWT_SIGNING_KEY": validSigningKey, "GATEWAY_SECRET": validGatewaySecret, "ANONYMOUS_SIGN_IN_ENABLED": "maybe"}, expectedProblem: "ANONYMOUS_SIGN_IN_ENABLED must be true or false"},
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
		"DATABASE_URL":    "postgres://localhost/baseveo",
		"JWT_SIGNING_KEY": validSigningKey,
		"GATEWAY_SECRET":  validGatewaySecret,
		"SMTP_HOST":       "smtp.example.com",
		"SMTP_SENDER":     "Baseveo <no-reply@example.com>",
		"SITE_URL":        "https://app.example.com/auth/callback",
	}
	maps.Copy(values, overrides)
	return values
}

func TestLoadLeavesEmailOffWithoutSMTPHost(t *testing.T) {
	lookup := environment(map[string]string{"DATABASE_URL": "postgres://localhost/baseveo", "JWT_SIGNING_KEY": validSigningKey, "GATEWAY_SECRET": validGatewaySecret})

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
	assert.Equal(t, "https://app.example.com/auth/callback", settings.SiteURL.String())
	assert.True(t, settings.Email.ConfirmationRequired)
}

// withOAuth returns a valid configuration with the GitHub provider set, changed by overrides.
func withOAuth(overrides map[string]string) map[string]string {
	values := map[string]string{
		"DATABASE_URL":               "postgres://localhost/baseveo",
		"JWT_SIGNING_KEY":            validSigningKey,
		"GATEWAY_SECRET":             validGatewaySecret,
		"SITE_URL":                   "https://app.example.com",
		"PUBLIC_URL":                 "https://api.example.com",
		"OAUTH_GITHUB_CLIENT_ID":     "client-id",
		"OAUTH_GITHUB_CLIENT_SECRET": "client-secret",
	}
	maps.Copy(values, overrides)
	return values
}

func TestLoadLeavesOAuthOffWithoutProviders(t *testing.T) {
	lookup := environment(map[string]string{"DATABASE_URL": "postgres://localhost/baseveo", "JWT_SIGNING_KEY": validSigningKey, "GATEWAY_SECRET": validGatewaySecret})

	settings, err := config.Load(lookup)

	require.NoError(t, err)
	assert.Nil(t, settings.OAuth)
}

func TestLoadReadsTheOAuthSettings(t *testing.T) {
	lookup := environment(withOAuth(map[string]string{"ADDITIONAL_REDIRECT_URLS": "http://localhost:3000"}))

	settings, err := config.Load(lookup)

	require.NoError(t, err)
	require.NotNil(t, settings.OAuth)
	assert.Equal(t, "https://api.example.com", settings.OAuth.PublicURL.String())
	assert.Equal(t, map[string]oauth.Credentials{"github": {ClientID: "client-id", ClientSecret: "client-secret"}}, settings.OAuth.Providers)
	require.Len(t, settings.AdditionalRedirectURLs, 1)
	assert.Equal(t, "http://localhost:3000", settings.AdditionalRedirectURLs[0].String())
}

func TestLoadReadsThePublicKeysStillAccepted(t *testing.T) {
	lookup := environment(map[string]string{
		"DATABASE_URL":    "postgres://localhost/baseveo",
		"JWT_SIGNING_KEY": validSigningKey,
		"JWT_PUBLIC_KEYS": previousPublicKey,
		"GATEWAY_SECRET":  validGatewaySecret,
	})

	settings, err := config.Load(lookup)

	require.NoError(t, err)
	require.Len(t, settings.OtherPublicKeys, 1)
	assert.Equal(t, previousPublicKey, settings.OtherPublicKeys[0].Encode())
}

func TestLoadReadsTheMFAKeyAndAnonymousSignIn(t *testing.T) {
	lookup := environment(map[string]string{
		"DATABASE_URL": "postgres://localhost/baseveo", "JWT_SIGNING_KEY": validSigningKey, "GATEWAY_SECRET": validGatewaySecret,
		"MFA_ENCRYPTION_KEY": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", "ANONYMOUS_SIGN_IN_ENABLED": "true",
	})

	settings, err := config.Load(lookup)

	require.NoError(t, err)
	assert.NotNil(t, settings.MFAKey)
	assert.True(t, settings.AnonymousSignInEnabled)
}
