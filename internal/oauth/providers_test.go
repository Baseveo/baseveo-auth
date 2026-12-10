package oauth_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/baseveo/baseveo-auth/internal/oauth"
)

const (
	workTenant        = "72f988bf-86f1-41af-91ab-2d7cd011db47"
	multiTenantIssuer = "https://login.microsoftonline.com/{tenantid}/v2.0"
)

func jsonResponse(t *testing.T, document map[string]any) fakeResponse {
	t.Helper()
	encoded, err := json.Marshal(document)
	require.NoError(t, err)
	return fakeResponse{status: http.StatusOK, body: string(encoded)}
}

// microsoftDiscovery is the discovery document of a Microsoft tenant, as login.microsoftonline.com
// serves it: for common and organizations, the issuer holds a placeholder.
func microsoftDiscovery(t *testing.T, tenant, issuer string) fakeResponse {
	t.Helper()
	base := "https://login.microsoftonline.com/" + tenant
	return jsonResponse(t, map[string]any{ //nolint:gosec // G101: the token_endpoint field holds a test endpoint URL, not a credential
		"issuer":                                issuer,
		"authorization_endpoint":                base + "/oauth2/v2.0/authorize",
		"token_endpoint":                        base + "/oauth2/v2.0/token",
		"jwks_uri":                              base + "/discovery/v2.0/keys",
		"userinfo_endpoint":                     "https://graph.microsoft.com/oidc/userinfo",
		"token_endpoint_auth_methods_supported": []string{"client_secret_post", "private_key_jwt", "client_secret_basic"},
	})
}

func microsoftClaims(tenantID string) jwt.MapClaims {
	claims := validClaims()
	claims["iss"] = "https://login.microsoftonline.com/" + tenantID + "/v2.0"
	claims["tid"] = tenantID
	claims["name"] = "Bob Smith"
	delete(claims, "email_verified")
	return claims
}

func newMicrosoft(t *testing.T, tenant string, discovery fakeResponse, claims jwt.MapClaims) (*oauth.OIDCProvider, *fakeProvider) {
	t.Helper()
	key := rsaSigningKey(t, "key-1")
	client, fake := newClient(map[string]fakeResponse{
		"/" + tenant + "/v2.0/.well-known/openid-configuration": discovery,
		"/" + tenant + "/discovery/v2.0/keys":                   keySet(t, key.jwk(t)),
		"/" + tenant + "/oauth2/v2.0/token":                     tokenResponse(t, map[string]any{"access_token": "provider-token", "id_token": idToken(t, key, claims)}),
	})
	provider := oauth.NewMicrosoft(oauth.MicrosoftSettings{Credentials: testCredentials, Tenant: tenant}, client, func() time.Time { return oidcNow })
	return provider, fake
}

func TestMicrosoftAcceptsAnAccountFromAnyTenantOnCommon(t *testing.T) {
	tests := []struct {
		name            string
		tenantID        string
		domainVerified  any
		expectedProfile oauth.Profile
	}{
		{
			name: "personal account: address verified by Microsoft", tenantID: oauth.MicrosoftConsumersTenant,
			expectedProfile: oauth.Profile{ID: "user-1234", Email: "bob@example.com", EmailVerified: true, Name: "Bob Smith"},
		},
		{
			name: "work account without xms_edov: address not trusted", tenantID: workTenant,
			expectedProfile: oauth.Profile{ID: "user-1234", Email: "bob@example.com", EmailVerified: false, Name: "Bob Smith"},
		},
		{
			name: "work account whose tenant owns the domain", tenantID: workTenant, domainVerified: true,
			expectedProfile: oauth.Profile{ID: "user-1234", Email: "bob@example.com", EmailVerified: true, Name: "Bob Smith"},
		},
		{
			name: "work account whose tenant does not own the domain", tenantID: workTenant, domainVerified: false,
			expectedProfile: oauth.Profile{ID: "user-1234", Email: "bob@example.com", EmailVerified: false, Name: "Bob Smith"},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			claims := microsoftClaims(test.tenantID)
			if test.domainVerified != nil {
				claims["xms_edov"] = test.domainVerified
			}
			// Microsoft sends no email_verified: one in the token must not count.
			claims["email_verified"] = true
			provider, _ := newMicrosoft(t, "common", microsoftDiscovery(t, "common", multiTenantIssuer), claims)

			profile, err := provider.Exchange(t.Context(), oidcExchange)

			require.NoError(t, err)
			assert.Equal(t, test.expectedProfile, profile)
		})
	}
}

func TestMicrosoftRefusesAnIDTokenWhoseIssuerIsNotItsTenant(t *testing.T) {
	tests := []struct {
		name   string
		claims jwt.MapClaims
	}{
		{name: "issuer of another tenant", claims: func() jwt.MapClaims {
			claims := microsoftClaims(workTenant)
			claims["iss"] = "https://login.microsoftonline.com/" + oauth.MicrosoftConsumersTenant + "/v2.0"
			return claims
		}()},
		{name: "issuer left with the placeholder", claims: func() jwt.MapClaims {
			claims := microsoftClaims(workTenant)
			claims["iss"] = multiTenantIssuer
			return claims
		}()},
		{name: "no tenant", claims: func() jwt.MapClaims {
			claims := microsoftClaims(workTenant)
			delete(claims, "tid")
			return claims
		}()},
		{name: "tenant that is not a GUID", claims: func() jwt.MapClaims {
			claims := microsoftClaims("evil.example.net")
			return claims
		}()},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			provider, _ := newMicrosoft(t, "common", microsoftDiscovery(t, "common", multiTenantIssuer), test.claims)

			_, err := provider.Exchange(t.Context(), oidcExchange)

			require.ErrorContains(t, err, "check microsoft ID token")
		})
	}
}

func TestMicrosoftOrganizationsRefusesPersonalAccounts(t *testing.T) {
	provider, _ := newMicrosoft(t, "organizations", microsoftDiscovery(t, "organizations", multiTenantIssuer), microsoftClaims(oauth.MicrosoftConsumersTenant))

	_, err := provider.Exchange(t.Context(), oidcExchange)

	require.ErrorContains(t, err, "only work and school accounts")
}

func TestMicrosoftSingleTenantAcceptsOnlyItsTenant(t *testing.T) {
	tenantIssuer := "https://login.microsoftonline.com/" + workTenant + "/v2.0"

	t.Run("its own tenant", func(t *testing.T) {
		provider, _ := newMicrosoft(t, workTenant, microsoftDiscovery(t, workTenant, tenantIssuer), microsoftClaims(workTenant))

		_, err := provider.Exchange(t.Context(), oidcExchange)

		require.NoError(t, err)
	})
	t.Run("another tenant", func(t *testing.T) {
		provider, _ := newMicrosoft(t, workTenant, microsoftDiscovery(t, workTenant, tenantIssuer), microsoftClaims(oauth.MicrosoftConsumersTenant))

		_, err := provider.Exchange(t.Context(), oidcExchange)

		require.ErrorContains(t, err, "issuer")
	})
	t.Run("document naming another tenant", func(t *testing.T) {
		otherIssuer := "https://login.microsoftonline.com/" + oauth.MicrosoftConsumersTenant + "/v2.0"
		provider, _ := newMicrosoft(t, workTenant, microsoftDiscovery(t, workTenant, otherIssuer), microsoftClaims(oauth.MicrosoftConsumersTenant))

		_, err := provider.Exchange(t.Context(), oidcExchange)

		require.ErrorContains(t, err, "names issuer")
	})
}

func TestMicrosoftAuthorizationURLAsksForTheAddressAndTheName(t *testing.T) {
	provider, _ := newMicrosoft(t, "common", microsoftDiscovery(t, "common", multiTenantIssuer), microsoftClaims(workTenant))

	authorizationURL, err := provider.AuthorizationURL(t.Context(), oauth.AuthorizationRequest{State: "s", CodeChallenge: "c", Nonce: testNonce, RedirectURI: callbackURL})

	require.NoError(t, err)
	parsed, err := url.Parse(authorizationURL)
	require.NoError(t, err)
	assert.Equal(t, "/common/oauth2/v2.0/authorize", parsed.Path)
	assert.Equal(t, "openid email profile", parsed.Query().Get("scope"))
	assert.Equal(t, "c", parsed.Query().Get("code_challenge"))
}

// appleKey is a Sign in with Apple private key, as the .p8 file Apple gives holds it.
func appleKey(t *testing.T) (*ecdsa.PrivateKey, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	encoded, err := x509.MarshalPKCS8PrivateKey(key)
	require.NoError(t, err)
	return key, string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: encoded}))
}

func newApple(t *testing.T, claims jwt.MapClaims) (*oauth.OIDCProvider, *fakeProvider, *ecdsa.PrivateKey) {
	t.Helper()
	privateKey, _ := appleKey(t)
	key := rsaSigningKey(t, "key-1")
	client, fake := newClient(map[string]fakeResponse{
		"/.well-known/openid-configuration": jsonResponse(t, map[string]any{ //nolint:gosec // G101: the token_endpoint field holds Apple's public endpoint URL, not a credential
			"issuer":                                "https://appleid.apple.com",
			"authorization_endpoint":                "https://appleid.apple.com/auth/authorize",
			"token_endpoint":                        "https://appleid.apple.com/auth/token",
			"jwks_uri":                              "https://appleid.apple.com/auth/keys",
			"token_endpoint_auth_methods_supported": []string{"client_secret_post"},
		}),
		"/auth/keys":  keySet(t, key.jwk(t)),
		"/auth/token": tokenResponse(t, map[string]any{"access_token": "provider-token", "id_token": idToken(t, key, claims)}),
	})
	provider := oauth.NewApple(oauth.AppleSettings{
		ClientID: "com.example.web", TeamID: "TEAM123456", KeyID: "KEY1234567", PrivateKey: privateKey,
	}, client, func() time.Time { return oidcNow })
	return provider, fake, privateKey
}

func appleClaims() jwt.MapClaims {
	claims := validClaims()
	claims["iss"] = "https://appleid.apple.com"
	claims["aud"] = "com.example.web"
	// Apple sends booleans as strings.
	claims["email_verified"] = "true"
	claims["is_private_email"] = "true"
	claims["email"] = "x7k2@privaterelay.appleid.com"
	return claims
}

func TestAppleAuthorizationURLAsksForAFormPostWithoutPKCE(t *testing.T) {
	provider, _, _ := newApple(t, appleClaims())

	authorizationURL, err := provider.AuthorizationURL(t.Context(), oauth.AuthorizationRequest{State: "the-state", CodeChallenge: "the-challenge", Nonce: testNonce, RedirectURI: callbackURL})

	require.NoError(t, err)
	parsed, err := url.Parse(authorizationURL)
	require.NoError(t, err)
	assert.Equal(t, "appleid.apple.com", parsed.Host)
	assert.Equal(t, url.Values{
		"client_id":     {"com.example.web"},
		"redirect_uri":  {callbackURL},
		"response_type": {"code"},
		"response_mode": {"form_post"},
		"scope":         {"openid name email"},
		"state":         {"the-state"},
		"nonce":         {testNonce},
	}, parsed.Query())
}

func TestAppleExchangeSignsItsClientSecretAndReadsTheFirstSignInName(t *testing.T) {
	provider, fake, privateKey := newApple(t, appleClaims())
	exchange := oidcExchange
	exchange.User = `{"name":{"firstName":"Bob","lastName":"Smith"},"email":"x7k2@privaterelay.appleid.com"}`

	profile, err := provider.Exchange(t.Context(), exchange)

	require.NoError(t, err)
	assert.Equal(t, oauth.Profile{ID: "user-1234", Email: "x7k2@privaterelay.appleid.com", EmailVerified: true, Name: "Bob Smith"}, profile)
	form := fake.forms[1]
	assert.Empty(t, form.Get("code_verifier"))
	assert.Equal(t, "com.example.web", form.Get("client_id"))
	_, _, hasBasicAuth := fake.requests[1].BasicAuth()
	assert.False(t, hasBasicAuth)

	var secret jwt.RegisteredClaims
	token, err := jwt.ParseWithClaims(form.Get("client_secret"), &secret, func(*jwt.Token) (any, error) { return &privateKey.PublicKey, nil },
		jwt.WithValidMethods([]string{"ES256"}), jwt.WithTimeFunc(func() time.Time { return oidcNow }))
	require.NoError(t, err)
	assert.Equal(t, "KEY1234567", token.Header["kid"])
	assert.Equal(t, "TEAM123456", secret.Issuer)
	assert.Equal(t, "com.example.web", secret.Subject)
	assert.Equal(t, jwt.ClaimStrings{"https://appleid.apple.com"}, secret.Audience)
	assert.Equal(t, oidcNow.Add(5*time.Minute), secret.ExpiresAt.UTC())
}

func TestAppleNameIsLeftOutWhenItCannotBeRead(t *testing.T) {
	tests := []struct {
		name string
		user string
	}{
		{name: "later sign-in", user: ""},
		{name: "not JSON", user: "Bob Smith"},
		{name: "too long", user: `{"name":{"firstName":"` + strings.Repeat("B", 300) + `"}}`},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			provider, _, _ := newApple(t, appleClaims())
			exchange := oidcExchange
			exchange.User = test.user

			profile, err := provider.Exchange(t.Context(), exchange)

			require.NoError(t, err)
			assert.Empty(t, profile.Name)
		})
	}
}

func TestAppleRefusesAnIDTokenForAnotherServicesID(t *testing.T) {
	claims := appleClaims()
	claims["aud"] = "com.other.web"
	provider, _, _ := newApple(t, claims)

	_, err := provider.Exchange(t.Context(), oidcExchange)

	require.ErrorContains(t, err, "check apple ID token")
}

func TestParseApplePrivateKey(t *testing.T) {
	_, encoded := appleKey(t)
	rsaKey, _, _ := testKeys(t)
	rsaEncoded, err := x509.MarshalPKCS8PrivateKey(rsaKey)
	require.NoError(t, err)
	p384, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	require.NoError(t, err)
	p384Encoded, err := x509.MarshalPKCS8PrivateKey(p384)
	require.NoError(t, err)

	tests := []struct {
		name      string
		encoded   string
		expectErr string
	}{
		{name: "PEM from the .p8 file", encoded: encoded},
		{name: "PEM with escaped line breaks", encoded: strings.ReplaceAll(encoded, "\n", `\n`)},
		{name: "not PEM", encoded: "MIGTAgEAMBMGByqGSM49", expectErr: "expected the PEM content"},
		{name: "RSA key", encoded: string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: rsaEncoded})), expectErr: "expected a P-256 key"},
		{name: "P-384 key", encoded: string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: p384Encoded})), expectErr: "expected a P-256 key"},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			key, err := oauth.ParseApplePrivateKey(test.encoded)

			if test.expectErr != "" {
				require.ErrorContains(t, err, test.expectErr)
				return
			}
			require.NoError(t, err)
			assert.NotNil(t, key)
		})
	}
}
