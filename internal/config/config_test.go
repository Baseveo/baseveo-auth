package config_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	cryptorand "crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"io/fs"
	"maps"
	"math/rand/v2"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/baseveo/baseveo-auth/internal/config"
	"github.com/baseveo/baseveo-auth/internal/emailtemplate"
	"github.com/baseveo/baseveo-auth/internal/encryption"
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
		Port:                     "8001",
		DatabaseURL:              "postgres://localhost/baseveo",
		SigningKey:               settings.SigningKey,
		GatewaySecret:            validGatewaySecret,
		JWTIssuer:                "baseveo-auth",
		AccessTokenLifetime:      15 * time.Minute,
		RefreshTokenLifetime:     30 * 24 * time.Hour,
		SSRSessionInactivity:     7 * 24 * time.Hour,
		SSRSessionLifetime:       30 * 24 * time.Hour,
		SignUpEnabled:            true,
		PasswordMinLength:        15,
		SecureEmailChangeEnabled: true,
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
		{name: "empty email queue", values: withEmail(map[string]string{"EMAIL_QUEUE_LIMIT": "0"}), expectedProblem: "EMAIL_QUEUE_LIMIT must be a number from 1 to 1000000"},
		{name: "unparsable email concurrency", values: withEmail(map[string]string{"EMAIL_CONCURRENCY": "many"}), expectedProblem: "EMAIL_CONCURRENCY must be a number from 1 to 100"},
		{name: "unparsable SMTP TLS flag", values: withEmail(map[string]string{"SMTP_REQUIRE_TLS": "maybe"}), expectedProblem: "SMTP_REQUIRE_TLS must be true or false"},
		{name: "OAuth client ID without secret", values: withOAuth(map[string]string{"OAUTH_GITHUB_CLIENT_SECRET": ""}), expectedProblem: "OAUTH_GITHUB_CLIENT_ID and OAUTH_GITHUB_CLIENT_SECRET must be set together"},
		{name: "OAuth without public URL", values: withOAuth(map[string]string{"PUBLIC_URL": ""}), expectedProblem: "PUBLIC_URL must be the gateway's public http or https URL"},
		{name: "OAuth without site URL", values: withOAuth(map[string]string{"SITE_URL": ""}), expectedProblem: "SITE_URL must be an absolute http or https URL"},
		{name: "relative additional redirect URL", values: withOAuth(map[string]string{"ADDITIONAL_REDIRECT_URLS": "https://app.example.com, /mobile"}), expectedProblem: "ADDITIONAL_REDIRECT_URLS must hold absolute http or https URLs or application addresses such as myapp://callback, separated by commas: \"/mobile\" is neither"},
		{name: "web redirect URL without host", values: withOAuth(map[string]string{"ADDITIONAL_REDIRECT_URLS": "https:///callback"}), expectedProblem: "ADDITIONAL_REDIRECT_URLS: \"https:///callback\" has no host"},
		{name: "javascript redirect URL", values: withOAuth(map[string]string{"ADDITIONAL_REDIRECT_URLS": "javascript://alert(1)"}), expectedProblem: "ADDITIONAL_REDIRECT_URLS: the javascript scheme cannot receive OAuth codes"},
		{name: "data redirect URL", values: withOAuth(map[string]string{"ADDITIONAL_REDIRECT_URLS": "data:text/html,hello"}), expectedProblem: "ADDITIONAL_REDIRECT_URLS: the data scheme cannot receive OAuth codes"},
		{name: "file redirect URL", values: withOAuth(map[string]string{"ADDITIONAL_REDIRECT_URLS": "FILE:///etc/passwd"}), expectedProblem: "ADDITIONAL_REDIRECT_URLS: the file scheme cannot receive OAuth codes"},
		{name: "opaque application address", values: withOAuth(map[string]string{"ADDITIONAL_REDIRECT_URLS": "myapp:callback"}), expectedProblem: "ADDITIONAL_REDIRECT_URLS: \"myapp:callback\" must be written myapp://… or myapp:/…"},
		{name: "application address with credentials", values: withOAuth(map[string]string{"ADDITIONAL_REDIRECT_URLS": "myapp://user@callback"}), expectedProblem: "is neither"},
		{name: "OIDC provider without issuer", values: withOIDC(map[string]string{"OAUTH_ACME_ISSUER": ""}), expectedProblem: "OAUTH_ACME_ISSUER must be the provider's https issuer URL"},
		{name: "OIDC issuer over http", values: withOIDC(map[string]string{"OAUTH_ACME_ISSUER": "http://idp.example.com"}), expectedProblem: "OAUTH_ACME_ISSUER must be the provider's https issuer URL"},
		{name: "OIDC issuer with query", values: withOIDC(map[string]string{"OAUTH_ACME_ISSUER": "https://idp.example.com/?tenant=1"}), expectedProblem: "OAUTH_ACME_ISSUER must be the provider's https issuer URL"},
		{name: "OIDC provider without secret", values: withOIDC(map[string]string{"OAUTH_ACME_CLIENT_SECRET": ""}), expectedProblem: "OAUTH_ACME_CLIENT_ID and OAUTH_ACME_CLIENT_SECRET are required for provider \"acme\""},
		{name: "OIDC provider named like a built-in one", values: withOIDC(map[string]string{"OAUTH_OIDC_PROVIDERS": "github"}), expectedProblem: "OAUTH_OIDC_PROVIDERS: \"github\" is reserved"},
		{name: "OIDC provider named like a sign-in method", values: withOIDC(map[string]string{"OAUTH_OIDC_PROVIDERS": "email"}), expectedProblem: "OAUTH_OIDC_PROVIDERS: \"email\" is reserved"},
		{name: "OIDC provider name with a dash", values: withOIDC(map[string]string{"OAUTH_OIDC_PROVIDERS": "my-idp"}), expectedProblem: "OAUTH_OIDC_PROVIDERS: \"my-idp\" must be 1 to 32 lowercase letters"},
		{name: "OIDC provider name in capitals", values: withOIDC(map[string]string{"OAUTH_OIDC_PROVIDERS": "ACME"}), expectedProblem: "OAUTH_OIDC_PROVIDERS: \"ACME\" must be 1 to 32 lowercase letters"},
		{name: "OIDC provider listed twice", values: withOIDC(map[string]string{"OAUTH_OIDC_PROVIDERS": "acme, acme"}), expectedProblem: "OAUTH_OIDC_PROVIDERS: \"acme\" is listed twice"},
		{name: "OIDC provider without public URL", values: withOIDC(map[string]string{"PUBLIC_URL": ""}), expectedProblem: "PUBLIC_URL must be the gateway's public http or https URL"},
		{name: "Microsoft tenant that is not one", values: withOAuth(map[string]string{"OAUTH_MICROSOFT_TENANT": "https://login.microsoftonline.com/common"}), expectedProblem: "OAUTH_MICROSOFT_TENANT must be common, organizations, consumers, a tenant ID or a tenant domain"},
		{name: "Apple without team ID", values: withApple(map[string]string{"OAUTH_APPLE_TEAM_ID": ""}), expectedProblem: "OAUTH_APPLE_TEAM_ID must be the 10-character team ID"},
		{name: "Apple without key ID", values: withApple(map[string]string{"OAUTH_APPLE_KEY_ID": "short"}), expectedProblem: "OAUTH_APPLE_KEY_ID must be the 10-character ID"},
		{name: "Apple without client ID", values: withApple(map[string]string{"OAUTH_APPLE_CLIENT_ID": ""}), expectedProblem: "OAUTH_APPLE_CLIENT_ID must be the Services ID"},
		{name: "Apple with an unreadable key", values: withApple(map[string]string{"OAUTH_APPLE_PRIVATE_KEY": "not-a-key"}), expectedProblem: "OAUTH_APPLE_PRIVATE_KEY: expected the PEM content"},
		{name: "OIDC provider named like Apple", values: withOIDC(map[string]string{"OAUTH_OIDC_PROVIDERS": "apple"}), expectedProblem: "OAUTH_OIDC_PROVIDERS: \"apple\" is reserved"},
		{name: "short MFA key", values: map[string]string{"DATABASE_URL": "postgres://x", "JWT_SIGNING_KEY": validSigningKey, "GATEWAY_SECRET": validGatewaySecret, "MFA_ENCRYPTION_KEY": "c2hvcnQ="}, expectedProblem: "MFA_ENCRYPTION_KEY: encryption key must be 32 bytes encoded in base64 (generate one with: auth generate-mfa-key)"},
		{name: "unparsable secure email change flag", values: map[string]string{"DATABASE_URL": "postgres://x", "JWT_SIGNING_KEY": validSigningKey, "GATEWAY_SECRET": validGatewaySecret, "SECURE_EMAIL_CHANGE_ENABLED": "maybe"}, expectedProblem: "SECURE_EMAIL_CHANGE_ENABLED must be true or false"},
		{name: "unparsable sign-up flag", values: map[string]string{"DATABASE_URL": "postgres://x", "JWT_SIGNING_KEY": validSigningKey, "GATEWAY_SECRET": validGatewaySecret, "SIGNUP_ENABLED": "maybe"}, expectedProblem: "SIGNUP_ENABLED must be true or false"},
		{name: "anonymous sign-in with sign-up disabled", values: map[string]string{"DATABASE_URL": "postgres://x", "JWT_SIGNING_KEY": validSigningKey, "GATEWAY_SECRET": validGatewaySecret, "SIGNUP_ENABLED": "false", "ANONYMOUS_SIGN_IN_ENABLED": "true"}, expectedProblem: "ANONYMOUS_SIGN_IN_ENABLED=true needs SIGNUP_ENABLED=true"},
		{name: "unparsable anonymous sign-in flag", values: map[string]string{"DATABASE_URL": "postgres://x", "JWT_SIGNING_KEY": validSigningKey, "GATEWAY_SECRET": validGatewaySecret, "ANONYMOUS_SIGN_IN_ENABLED": "maybe"}, expectedProblem: "ANONYMOUS_SIGN_IN_ENABLED must be true or false"},
		{name: "password minimum length not a number", values: map[string]string{"DATABASE_URL": "postgres://x", "JWT_SIGNING_KEY": validSigningKey, "GATEWAY_SECRET": validGatewaySecret, "PASSWORD_MIN_LENGTH": "ten"}, expectedProblem: "PASSWORD_MIN_LENGTH must be a number from 8 to 64"},
		{name: "password minimum length below 8", values: map[string]string{"DATABASE_URL": "postgres://x", "JWT_SIGNING_KEY": validSigningKey, "GATEWAY_SECRET": validGatewaySecret, "PASSWORD_MIN_LENGTH": "6"}, expectedProblem: "PASSWORD_MIN_LENGTH must be a number from 8 to 64"},
		{name: "password minimum length above 64", values: map[string]string{"DATABASE_URL": "postgres://x", "JWT_SIGNING_KEY": validSigningKey, "GATEWAY_SECRET": validGatewaySecret, "PASSWORD_MIN_LENGTH": "65"}, expectedProblem: "PASSWORD_MIN_LENGTH must be a number from 8 to 64"},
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

func TestLoadRequiresSMTPTLSUnlessTurnedOffByName(t *testing.T) {
	tests := []struct {
		name     string
		value    string
		expected bool
	}{
		{name: "unset", value: "", expected: true},
		{name: "explicitly required", value: "true", expected: true},
		{name: "turned off", value: "false", expected: false},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			lookup := environment(withEmail(map[string]string{"SMTP_REQUIRE_TLS": test.value}))

			settings, err := config.Load(lookup)

			require.NoError(t, err)
			require.NotNil(t, settings.Email)
			assert.Equal(t, test.expected, settings.Email.SMTP.RequireTLS)
		})
	}
}

func TestLoadRequiresEmailConfirmationByDefaultWhenEmailsCanBeSent(t *testing.T) {
	tests := []struct {
		name     string
		value    string
		expected bool
	}{
		{name: "unset", value: "", expected: true},
		{name: "explicitly required", value: "true", expected: true},
		{name: "explicitly not required", value: "false", expected: false},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			lookup := environment(withEmail(map[string]string{"EMAIL_CONFIRMATION_REQUIRED": test.value}))

			settings, err := config.Load(lookup)

			require.NoError(t, err)
			require.NotNil(t, settings.Email)
			assert.Equal(t, test.expected, settings.Email.ConfirmationRequired)
		})
	}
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
	lookup := environment(withOAuth(map[string]string{"ADDITIONAL_REDIRECT_URLS": "http://localhost:3000, myapp://auth/callback, com.example.app:/oauth"}))

	settings, err := config.Load(lookup)

	require.NoError(t, err)
	require.NotNil(t, settings.OAuth)
	assert.Equal(t, "https://api.example.com", settings.OAuth.PublicURL.String())
	assert.Equal(t, map[string]oauth.Credentials{"github": {ClientID: "client-id", ClientSecret: "client-secret"}}, settings.OAuth.Providers)
	require.Len(t, settings.AdditionalRedirectURLs, 3)
	assert.Equal(t, "http://localhost:3000", settings.AdditionalRedirectURLs[0].String())
	assert.Equal(t, "myapp://auth/callback", settings.AdditionalRedirectURLs[1].String())
	assert.Equal(t, "com.example.app:/oauth", settings.AdditionalRedirectURLs[2].String())
}

// withOIDC returns a valid configuration with one generic OpenID Connect provider, acme, changed
// by overrides.
func withOIDC(overrides map[string]string) map[string]string {
	values := map[string]string{ //nolint:gosec // G101: test credentials, not real ones
		"DATABASE_URL":             "postgres://localhost/baseveo",
		"JWT_SIGNING_KEY":          validSigningKey,
		"GATEWAY_SECRET":           validGatewaySecret,
		"SITE_URL":                 "https://app.example.com",
		"PUBLIC_URL":               "https://api.example.com",
		"OAUTH_OIDC_PROVIDERS":     "acme",
		"OAUTH_ACME_ISSUER":        "https://idp.example.com/realms/acme",
		"OAUTH_ACME_CLIENT_ID":     "acme-client-id",
		"OAUTH_ACME_CLIENT_SECRET": "acme-client-secret",
	}
	maps.Copy(values, overrides)
	return values
}

func TestLoadReadsTheOIDCProviders(t *testing.T) {
	lookup := environment(withOIDC(map[string]string{ //nolint:gosec // G101: test credentials, not real ones
		"OAUTH_OIDC_PROVIDERS":               " acme, local_keycloak ",
		"OAUTH_ACME_SCOPES":                  "email, profile groups",
		"OAUTH_LOCAL_KEYCLOAK_ISSUER":        "http://localhost:8080/realms/dev",
		"OAUTH_LOCAL_KEYCLOAK_CLIENT_ID":     "dev-client-id",
		"OAUTH_LOCAL_KEYCLOAK_CLIENT_SECRET": "dev-client-secret",
	}))

	settings, err := config.Load(lookup)

	require.NoError(t, err)
	require.NotNil(t, settings.OAuth)
	assert.Empty(t, settings.OAuth.Providers)
	assert.Equal(t, []oauth.OIDCSettings{
		{
			Name: "acme", Issuer: "https://idp.example.com/realms/acme",
			Credentials: oauth.Credentials{ClientID: "acme-client-id", ClientSecret: "acme-client-secret"}, //nolint:gosec // G101: test credentials, not real ones
			Scopes:      []string{"email", "profile", "groups"},
		},
		{
			Name: "local_keycloak", Issuer: "http://localhost:8080/realms/dev",
			Credentials: oauth.Credentials{ClientID: "dev-client-id", ClientSecret: "dev-client-secret"}, //nolint:gosec // G101: test credentials, not real ones
			Scopes:      []string{},
		},
	}, settings.OAuth.OIDCProviders)
}

// appleTestKey is a P-256 key in the PEM format of Apple's .p8 files.
var appleTestKey = func() string {
	key, err := ecdsa.GenerateKey(elliptic.P256(), cryptorand.Reader)
	if err != nil {
		panic(err)
	}
	encoded, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		panic(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: encoded}))
}()

// withApple returns a valid configuration with Sign in with Apple only, changed by overrides.
func withApple(overrides map[string]string) map[string]string {
	values := map[string]string{
		"DATABASE_URL":            "postgres://localhost/baseveo",
		"JWT_SIGNING_KEY":         validSigningKey,
		"GATEWAY_SECRET":          validGatewaySecret,
		"SITE_URL":                "https://app.example.com",
		"PUBLIC_URL":              "https://api.example.com",
		"OAUTH_APPLE_CLIENT_ID":   "com.example.web",
		"OAUTH_APPLE_TEAM_ID":     "TEAM123456",
		"OAUTH_APPLE_KEY_ID":      "KEY1234567",
		"OAUTH_APPLE_PRIVATE_KEY": appleTestKey,
	}
	maps.Copy(values, overrides)
	return values
}

func TestLoadReadsTheAppleSettings(t *testing.T) {
	settings, err := config.Load(environment(withApple(nil)))

	require.NoError(t, err)
	require.NotNil(t, settings.OAuth)
	require.NotNil(t, settings.OAuth.Apple)
	assert.Equal(t, "com.example.web", settings.OAuth.Apple.ClientID)
	assert.Equal(t, "TEAM123456", settings.OAuth.Apple.TeamID)
	assert.Equal(t, "KEY1234567", settings.OAuth.Apple.KeyID)
	assert.NotNil(t, settings.OAuth.Apple.PrivateKey)
	assert.Empty(t, settings.OAuth.Providers)
}

func TestLoadReadsTheMicrosoftSettings(t *testing.T) {
	tests := []struct {
		tenant   string
		expected string
	}{
		{tenant: "", expected: "common"},
		{tenant: "organizations", expected: "organizations"},
		{tenant: "72F988BF-86F1-41AF-91AB-2D7CD011DB47", expected: "72f988bf-86f1-41af-91ab-2d7cd011db47"},
		{tenant: "contoso.onmicrosoft.com", expected: "contoso.onmicrosoft.com"},
	}

	for _, test := range tests {
		t.Run(test.tenant, func(t *testing.T) {
			settings, err := config.Load(environment(withOAuth(map[string]string{
				"OAUTH_MICROSOFT_CLIENT_ID":     "microsoft-client-id",
				"OAUTH_MICROSOFT_CLIENT_SECRET": "microsoft-client-secret",
				"OAUTH_MICROSOFT_TENANT":        test.tenant,
			})))

			require.NoError(t, err)
			require.NotNil(t, settings.OAuth)
			assert.Equal(t, oauth.Credentials{ClientID: "microsoft-client-id", ClientSecret: "microsoft-client-secret"}, settings.OAuth.Providers["microsoft"])
			assert.Equal(t, test.expected, settings.OAuth.MicrosoftTenant)
		})
	}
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
	require.NotNil(t, settings.MFAKeys)
	assert.Equal(t, encryption.LegacyKeyID, settings.MFAKeys.WriterID())
	assert.True(t, settings.AnonymousSignInEnabled)
}

const (
	firstMFAKey  = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE="
	secondMFAKey = "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI="
)

func TestLoadReadsTheMFAKeyring(t *testing.T) {
	tests := []struct {
		name     string
		values   map[string]string
		files    map[string]string
		writerID string
		readable []string
	}{
		{
			name:     "a new key beside the legacy one, still writing with the legacy one",
			values:   map[string]string{"MFA_ENCRYPTION_KEY": firstMFAKey, "MFA_ENCRYPTION_KEYS": "2027:" + secondMFAKey, "MFA_ENCRYPTION_KEY_ID": "legacy"},
			writerID: "legacy", readable: []string{"legacy", "2027"},
		},
		{
			name:     "writing with the new key",
			values:   map[string]string{"MFA_ENCRYPTION_KEY": firstMFAKey, "MFA_ENCRYPTION_KEYS": "2027:" + secondMFAKey, "MFA_ENCRYPTION_KEY_ID": "2027"},
			writerID: "2027", readable: []string{"legacy", "2027"},
		},
		{
			name:     "a single named key writes without MFA_ENCRYPTION_KEY_ID",
			values:   map[string]string{"MFA_ENCRYPTION_KEYS": "2027:" + secondMFAKey},
			writerID: "2027", readable: []string{"2027"},
		},
		{
			name:     "keys from a mounted file, one per line",
			values:   map[string]string{"MFA_ENCRYPTION_KEYS_FILE": "/run/secrets/mfa-keys", "MFA_ENCRYPTION_KEY_ID": "2027"},
			files:    map[string]string{"/run/secrets/mfa-keys": "legacy:" + firstMFAKey + "\n2027:" + secondMFAKey + "\n"},
			writerID: "2027", readable: []string{"legacy", "2027"},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			values := map[string]string{"DATABASE_URL": "postgres://localhost/baseveo", "JWT_SIGNING_KEY": validSigningKey, "GATEWAY_SECRET": validGatewaySecret}
			maps.Copy(values, test.values)

			settings, err := config.LoadFrom(environment(values), files(test.files))

			require.NoError(t, err)
			require.NotNil(t, settings.MFAKeys)
			assert.Equal(t, test.writerID, settings.MFAKeys.WriterID())
			for _, id := range test.readable {
				assert.True(t, settings.MFAKeys.Has(id), id)
			}
		})
	}
}

func TestLoadRefusesAnUnsafeMFAKeyringWithoutPrintingKeys(t *testing.T) {
	tests := []struct {
		name            string
		values          map[string]string
		files           map[string]string
		expectedProblem string
	}{
		{name: "two keys and no writing key", values: map[string]string{"MFA_ENCRYPTION_KEY": firstMFAKey, "MFA_ENCRYPTION_KEYS": "2027:" + secondMFAKey}, expectedProblem: "MFA_ENCRYPTION_KEY_ID must name the key that encrypts: one of 2027, legacy"},
		{name: "writing key not configured", values: map[string]string{"MFA_ENCRYPTION_KEYS": "2027:" + secondMFAKey, "MFA_ENCRYPTION_KEY_ID": "2028"}, expectedProblem: "MFA_ENCRYPTION_KEY_ID: unknown encryption key"},
		{name: "writing key without any key", values: map[string]string{"MFA_ENCRYPTION_KEY_ID": "2027"}, expectedProblem: "MFA_ENCRYPTION_KEY_ID is set but no MFA key is"},
		{name: "legacy key given twice", values: map[string]string{"MFA_ENCRYPTION_KEY": firstMFAKey, "MFA_ENCRYPTION_KEYS": "legacy:" + secondMFAKey, "MFA_ENCRYPTION_KEY_ID": "legacy"}, expectedProblem: "MFA_ENCRYPTION_KEYS: legacy is MFA_ENCRYPTION_KEY, give it only once"},
		{name: "ID listed twice", values: map[string]string{"MFA_ENCRYPTION_KEYS": "2027:" + firstMFAKey + ",2027:" + secondMFAKey}, expectedProblem: "MFA_ENCRYPTION_KEYS: 2027 is listed twice"},
		{name: "same key under two IDs", values: map[string]string{"MFA_ENCRYPTION_KEYS": "2027:" + firstMFAKey + ",2028:" + firstMFAKey, "MFA_ENCRYPTION_KEY_ID": "2027"}, expectedProblem: "the same key is configured under two IDs: 2027 and 2028"},
		{name: "entry without ID", values: map[string]string{"MFA_ENCRYPTION_KEYS": secondMFAKey}, expectedProblem: "MFA_ENCRYPTION_KEYS: entry 1 is not ID:key"},
		{name: "short key", values: map[string]string{"MFA_ENCRYPTION_KEYS": "2027:c2hvcnQ="}, expectedProblem: "MFA_ENCRYPTION_KEYS: key 2027: encryption key must be 32 bytes"},
		{name: "invalid ID", values: map[string]string{"MFA_ENCRYPTION_KEYS": "Key 1:" + secondMFAKey}, expectedProblem: "MFA_ENCRYPTION_KEYS: entry 1 is not ID:key"},
		{name: "value and file both set", values: map[string]string{"MFA_ENCRYPTION_KEYS": "2027:" + secondMFAKey, "MFA_ENCRYPTION_KEYS_FILE": "/run/secrets/mfa-keys"}, files: map[string]string{"/run/secrets/mfa-keys": "2027:" + secondMFAKey}, expectedProblem: "set MFA_ENCRYPTION_KEYS or MFA_ENCRYPTION_KEYS_FILE, not both"},
		{name: "unreadable file", values: map[string]string{"MFA_ENCRYPTION_KEYS_FILE": "/run/secrets/missing"}, expectedProblem: "MFA_ENCRYPTION_KEYS_FILE: read /run/secrets/missing"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			values := map[string]string{"DATABASE_URL": "postgres://localhost/baseveo", "JWT_SIGNING_KEY": validSigningKey, "GATEWAY_SECRET": validGatewaySecret}
			maps.Copy(values, test.values)

			_, err := config.LoadFrom(environment(values), files(test.files))

			require.ErrorContains(t, err, test.expectedProblem)
			assert.NotContains(t, err.Error(), firstMFAKey[:12])
			assert.NotContains(t, err.Error(), secondMFAKey[:12])
		})
	}
}

// files serves contents as a read-only filesystem, without touching the disk.
func files(contents map[string]string) func(string) ([]byte, error) {
	return func(path string) ([]byte, error) {
		content, found := contents[path]
		if !found {
			return nil, fs.ErrNotExist
		}
		return []byte(content), nil
	}
}

func TestLoadReadsTheSignUpSwitch(t *testing.T) {
	tests := []struct {
		name     string
		value    string
		expected bool
	}{
		{name: "unset", value: "", expected: true},
		{name: "off", value: "false", expected: false},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			lookup := environment(map[string]string{
				"DATABASE_URL": "postgres://localhost/baseveo", "JWT_SIGNING_KEY": validSigningKey, "GATEWAY_SECRET": validGatewaySecret,
				"SIGNUP_ENABLED": test.value,
			})

			settings, err := config.Load(lookup)

			require.NoError(t, err)
			assert.Equal(t, test.expected, settings.SignUpEnabled)
		})
	}
}

func TestLoadReadsTheSecureEmailChangeSwitch(t *testing.T) {
	tests := []struct {
		name     string
		value    string
		expected bool
	}{
		{name: "unset", value: "", expected: true},
		{name: "off", value: "false", expected: false},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			lookup := environment(map[string]string{
				"DATABASE_URL": "postgres://localhost/baseveo", "JWT_SIGNING_KEY": validSigningKey, "GATEWAY_SECRET": validGatewaySecret,
				"SECURE_EMAIL_CHANGE_ENABLED": test.value,
			})

			settings, err := config.Load(lookup)

			require.NoError(t, err)
			assert.Equal(t, test.expected, settings.SecureEmailChangeEnabled)
		})
	}
}

func TestLoadReadsThePasswordMinLength(t *testing.T) {
	tests := []struct {
		name     string
		value    string
		expected int
	}{
		{name: "unset", value: "", expected: 15},
		{name: "lowest", value: "8", expected: 8},
		{name: "highest", value: "64", expected: 64},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			lookup := environment(map[string]string{
				"DATABASE_URL": "postgres://localhost/baseveo", "JWT_SIGNING_KEY": validSigningKey, "GATEWAY_SECRET": validGatewaySecret,
				"PASSWORD_MIN_LENGTH": test.value,
			})

			settings, err := config.Load(lookup)

			require.NoError(t, err)
			assert.Equal(t, test.expected, settings.PasswordMinLength)
		})
	}
}

func TestLoadReadsTheEmailTemplates(t *testing.T) {
	directory := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(directory, "confirmation.subject.txt"), []byte("Confirmez votre adresse\n"), 0o600))
	lookup := environment(withEmail(map[string]string{"EMAIL_TEMPLATES_DIR": directory}))

	settings, err := config.Load(lookup)

	require.NoError(t, err)
	require.NotNil(t, settings.Email)
	email, err := settings.Email.Templates.Render(emailtemplate.Confirmation, emailtemplate.Data{Link: "https://app.example.com/?token=abc"})
	require.NoError(t, err)
	assert.Equal(t, "Confirmez votre adresse", email.Subject)
}

func TestLoadUsesTheBuiltInEmailTemplatesByDefault(t *testing.T) {
	settings, err := config.Load(environment(withEmail(nil)))

	require.NoError(t, err)
	require.NotNil(t, settings.Email)
	email, err := settings.Email.Templates.Render(emailtemplate.Confirmation, emailtemplate.Data{Link: "https://app.example.com/?token=abc"})
	require.NoError(t, err)
	assert.Equal(t, "Confirm your email address", email.Subject)
}

func TestLoadReportsUnusableEmailTemplates(t *testing.T) {
	tests := []struct {
		name            string
		values          map[string]string
		expectedProblem string
	}{
		{name: "missing directory", values: withEmail(map[string]string{"EMAIL_TEMPLATES_DIR": "/does/not/exist"}), expectedProblem: "EMAIL_TEMPLATES_DIR: list email templates"},
		{name: "without SMTP", values: map[string]string{"DATABASE_URL": "postgres://localhost/baseveo", "JWT_SIGNING_KEY": validSigningKey, "GATEWAY_SECRET": validGatewaySecret, "EMAIL_TEMPLATES_DIR": "/templates"}, expectedProblem: "EMAIL_TEMPLATES_DIR needs SMTP_HOST"},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			_, err := config.Load(environment(test.values))

			require.Error(t, err)
			assert.Contains(t, err.Error(), test.expectedProblem)
		})
	}
}

func TestLoadChecksTheLimitsOfApplicationSessions(t *testing.T) {
	tests := []struct {
		name, inactivity, lifetime, expectedProblem string
	}{
		{name: "both set", inactivity: "10m", lifetime: "10m"},
		{name: "inactivity too short", inactivity: "9m", lifetime: "1h", expectedProblem: "SSR_SESSION_INACTIVITY must be at least 10m0s"},
		{name: "inactivity longer than the lifetime", inactivity: "2h", lifetime: "1h", expectedProblem: "SSR_SESSION_INACTIVITY must not be longer than SSR_SESSION_LIFETIME"},
		{name: "lifetime shorter than the default inactivity", lifetime: "24h", expectedProblem: "SSR_SESSION_INACTIVITY must not be longer than SSR_SESSION_LIFETIME"},
		{name: "not a duration", inactivity: "7 days", expectedProblem: "SSR_SESSION_INACTIVITY"},
		{name: "negative lifetime", lifetime: "-1h", expectedProblem: "SSR_SESSION_LIFETIME must be positive"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			_, err := config.Load(environment(map[string]string{
				"DATABASE_URL": "postgres://x", "JWT_SIGNING_KEY": validSigningKey, "GATEWAY_SECRET": validGatewaySecret,
				"SSR_SESSION_INACTIVITY": test.inactivity, "SSR_SESSION_LIFETIME": test.lifetime,
			}))

			if test.expectedProblem == "" {
				require.NoError(t, err)
				return
			}
			require.ErrorContains(t, err, test.expectedProblem)
		})
	}
}

func TestLoadReadsTheUnconfirmedUserRetention(t *testing.T) {
	tests := []struct {
		name     string
		value    string
		expected time.Duration
	}{
		{name: "unset keeps them", value: "", expected: 0},
		{name: "kept forever", value: "0", expected: 0},
		{name: "a week", value: "168h", expected: 7 * 24 * time.Hour},
		{name: "lowest", value: "24h", expected: 24 * time.Hour},
		{name: "longer", value: "720h", expected: 30 * 24 * time.Hour},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			lookup := environment(map[string]string{
				"DATABASE_URL": "postgres://localhost/baseveo", "JWT_SIGNING_KEY": validSigningKey, "GATEWAY_SECRET": validGatewaySecret,
				"UNCONFIRMED_USER_RETENTION": test.value,
			})

			settings, err := config.Load(lookup)

			require.NoError(t, err)
			assert.Equal(t, test.expected, settings.UnconfirmedUserRetention)
		})
	}
}

func TestLoadRefusesAnUnconfirmedUserRetentionShorterThanALink(t *testing.T) {
	for _, value := range []string{"23h", "-1h", "a week"} {
		t.Run(value, func(t *testing.T) {
			lookup := environment(map[string]string{
				"DATABASE_URL": "postgres://localhost/baseveo", "JWT_SIGNING_KEY": validSigningKey, "GATEWAY_SECRET": validGatewaySecret,
				"UNCONFIRMED_USER_RETENTION": value,
			})

			_, err := config.Load(lookup)

			assert.ErrorContains(t, err, "UNCONFIRMED_USER_RETENTION must be 0")
		})
	}
}

func TestTheEmailQueueHasDefaultLimitsAndAKeyThatFollowsTheSigningKey(t *testing.T) {
	settings, err := config.Load(environment(withEmail(nil)))
	require.NoError(t, err)
	again, err := config.Load(environment(withEmail(map[string]string{"EMAIL_QUEUE_LIMIT": "50", "EMAIL_CONCURRENCY": "2"})))
	require.NoError(t, err)

	assert.Equal(t, 10000, settings.Email.QueueLimit)
	assert.Equal(t, 4, settings.Email.Concurrency)
	assert.Equal(t, 50, again.Email.QueueLimit)
	assert.Equal(t, 2, again.Email.Concurrency)
	assert.Equal(t, settings.Email.QueueKey.ID(), again.Email.QueueKey.ID())
}
