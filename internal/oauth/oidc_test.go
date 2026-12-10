package oauth_test

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/url"
	"sync"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/baseveo/baseveo-auth/internal/oauth"
)

const (
	testIssuer = "https://idp.example.com/realms/acme"
	testNonce  = "the-nonce-of-this-sign-in"
)

var oidcNow = time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)

// signingKey is a provider key: the private half signs ID tokens, the public half is in the JWKS.
type signingKey struct {
	id      string
	method  jwt.SigningMethod
	private crypto.Signer
}

var (
	keysOnce sync.Once
	rsaKey   *rsa.PrivateKey
	ecKey    *ecdsa.PrivateKey
	edKey    ed25519.PrivateKey
)

// testKeys generates the keys once: RSA generation is slow.
func testKeys(t *testing.T) (rsaSigner, ecSigner, edSigner crypto.Signer) {
	t.Helper()
	keysOnce.Do(func() {
		var err error
		rsaKey, err = rsa.GenerateKey(rand.Reader, 2048)
		require.NoError(t, err)
		ecKey, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		require.NoError(t, err)
		_, edKey, err = ed25519.GenerateKey(rand.Reader)
		require.NoError(t, err)
	})
	return rsaKey, ecKey, edKey
}

func rsaSigningKey(t *testing.T, id string) signingKey {
	t.Helper()
	signer, _, _ := testKeys(t)
	return signingKey{id: id, method: jwt.SigningMethodRS256, private: signer}
}

// jwk is the public half of key, in the JWKS format.
func (key signingKey) jwk(t *testing.T) map[string]any {
	t.Helper()
	encode := func(bytes []byte) string { return base64.RawURLEncoding.EncodeToString(bytes) }
	switch public := key.private.Public().(type) {
	case *rsa.PublicKey:
		return map[string]any{"kty": "RSA", "kid": key.id, "use": "sig", "n": encode(public.N.Bytes()), "e": encode(big.NewInt(int64(public.E)).Bytes())}
	case *ecdsa.PublicKey:
		encoded, err := public.Bytes()
		require.NoError(t, err)
		return map[string]any{"kty": "EC", "kid": key.id, "crv": "P-256", "x": encode(encoded[1:33]), "y": encode(encoded[33:])}
	case ed25519.PublicKey:
		return map[string]any{"kty": "OKP", "kid": key.id, "crv": "Ed25519", "x": encode(public)}
	default:
		t.Fatalf("unexpected key type %T", public)
		return nil
	}
}

func keySet(t *testing.T, keys ...any) fakeResponse {
	t.Helper()
	encoded, err := json.Marshal(map[string]any{"keys": keys})
	require.NoError(t, err)
	return fakeResponse{status: http.StatusOK, body: string(encoded)}
}

// validClaims are the claims of an ID token that the provider under test would accept.
func validClaims() jwt.MapClaims {
	return jwt.MapClaims{
		"iss":            testIssuer,
		"sub":            "user-1234",
		"aud":            "client-id",
		"iat":            oidcNow.Add(-time.Minute).Unix(),
		"exp":            oidcNow.Add(5 * time.Minute).Unix(),
		"nonce":          testNonce,
		"email":          "bob@example.com",
		"email_verified": true,
	}
}

func idToken(t *testing.T, key signingKey, claims jwt.MapClaims) string {
	t.Helper()
	token := jwt.NewWithClaims(key.method, claims)
	if key.id != "" {
		token.Header["kid"] = key.id
	}
	signed, err := token.SignedString(key.private)
	require.NoError(t, err)
	return signed
}

func tokenResponse(t *testing.T, fields map[string]any) fakeResponse {
	t.Helper()
	encoded, err := json.Marshal(fields)
	require.NoError(t, err)
	return fakeResponse{status: http.StatusOK, body: string(encoded)}
}

func discoveryResponse(t *testing.T, overrides map[string]any) fakeResponse {
	t.Helper()
	document := map[string]any{ //nolint:gosec // G101: the token_endpoint field holds a test endpoint URL, not a credential
		"issuer":                 testIssuer,
		"authorization_endpoint": "https://idp.example.com/realms/acme/authorize",
		"token_endpoint":         "https://idp.example.com/realms/acme/token",
		"userinfo_endpoint":      "https://idp.example.com/realms/acme/userinfo",
		"jwks_uri":               "https://idp.example.com/realms/acme/jwks",
	}
	for field, value := range overrides {
		if value == nil {
			delete(document, field)
		} else {
			document[field] = value
		}
	}
	encoded, err := json.Marshal(document)
	require.NoError(t, err)
	return fakeResponse{status: http.StatusOK, body: string(encoded)}
}

// testClock is the provider's clock, moved forward by tests that check caching.
type testClock struct {
	mutex sync.Mutex
	now   time.Time
}

func (clock *testClock) Now() time.Time {
	clock.mutex.Lock()
	defer clock.mutex.Unlock()
	return clock.now
}

func (clock *testClock) advance(duration time.Duration) {
	clock.mutex.Lock()
	defer clock.mutex.Unlock()
	clock.now = clock.now.Add(duration)
}

// newOIDC returns a provider for testIssuer whose discovery document, key set and token answer
// are the given ones.
func newOIDC(t *testing.T, responses map[string]fakeResponse, scopes ...string) (*oauth.OIDCProvider, *fakeProvider, *testClock) {
	t.Helper()
	all := map[string]fakeResponse{
		"/realms/acme/.well-known/openid-configuration": discoveryResponse(t, nil),
		"/realms/acme/jwks":                             keySet(t, rsaSigningKey(t, "key-1").jwk(t)),
	}
	for path, response := range responses {
		all[path] = response
	}
	client, fake := newClient(all)
	clock := &testClock{now: oidcNow}
	provider := oauth.NewOIDC(oauth.OIDCSettings{Name: "acme", Issuer: testIssuer, Credentials: testCredentials, Scopes: scopes}, client, clock.Now)
	return provider, fake, clock
}

var oidcExchange = oauth.CodeExchange{Code: "provider-code", CodeVerifier: "our-verifier", Nonce: testNonce, RedirectURI: callbackURL}

func TestOIDCAuthorizationURLUsesTheDiscoveredEndpoint(t *testing.T) {
	provider, fake, _ := newOIDC(t, nil, "email", "profile", "openid")
	request := oauth.AuthorizationRequest{State: "the-state", CodeChallenge: "the-challenge", Nonce: testNonce, RedirectURI: callbackURL}

	first, firstErr := provider.AuthorizationURL(t.Context(), request)
	_, secondErr := provider.AuthorizationURL(t.Context(), request)

	require.NoError(t, firstErr)
	require.NoError(t, secondErr)
	parsed, err := url.Parse(first)
	require.NoError(t, err)
	assert.Equal(t, "idp.example.com", parsed.Host)
	assert.Equal(t, "/realms/acme/authorize", parsed.Path)
	assert.Equal(t, url.Values{
		"client_id":             {"client-id"},
		"redirect_uri":          {callbackURL},
		"response_type":         {"code"},
		"scope":                 {"openid email profile"},
		"state":                 {"the-state"},
		"code_challenge":        {"the-challenge"},
		"code_challenge_method": {"S256"},
		"nonce":                 {testNonce},
	}, parsed.Query())
	assert.Equal(t, 1, fake.requestsTo("/realms/acme/.well-known/openid-configuration"), "the discovery document is reused")
}

func TestOIDCRequestsTheEmailScopeByDefault(t *testing.T) {
	provider, _, _ := newOIDC(t, nil)

	authorizationURL, err := provider.AuthorizationURL(t.Context(), oauth.AuthorizationRequest{State: "s", CodeChallenge: "c", Nonce: testNonce, RedirectURI: callbackURL})

	require.NoError(t, err)
	parsed, err := url.Parse(authorizationURL)
	require.NoError(t, err)
	assert.Equal(t, "openid email", parsed.Query().Get("scope"))
}

func TestOIDCAuthorizationURLRequiresANonce(t *testing.T) {
	provider, _, _ := newOIDC(t, nil)

	_, err := provider.AuthorizationURL(t.Context(), oauth.AuthorizationRequest{State: "s", CodeChallenge: "c", RedirectURI: callbackURL})

	require.ErrorContains(t, err, "nonce")
}

func TestOIDCExchangeReturnsTheAccountOfTheIDToken(t *testing.T) {
	rsaSigner, ecSigner, edSigner := testKeys(t)
	tests := []struct {
		name string
		key  signingKey
	}{
		{name: "RS256", key: signingKey{id: "rsa", method: jwt.SigningMethodRS256, private: rsaSigner}},
		{name: "PS256", key: signingKey{id: "rsa", method: jwt.SigningMethodPS256, private: rsaSigner}},
		{name: "ES256", key: signingKey{id: "ec", method: jwt.SigningMethodES256, private: ecSigner}},
		{name: "EdDSA", key: signingKey{id: "ed", method: jwt.SigningMethodEdDSA, private: edSigner}},
		{name: "no key ID", key: signingKey{method: jwt.SigningMethodES256, private: ecSigner}},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			provider, fake, _ := newOIDC(t, map[string]fakeResponse{
				"/realms/acme/jwks":  keySet(t, signingKey{id: "rsa", private: rsaSigner}.jwk(t), signingKey{id: "ec", private: ecSigner}.jwk(t), signingKey{id: "ed", private: edSigner}.jwk(t)),
				"/realms/acme/token": tokenResponse(t, map[string]any{"access_token": "provider-token", "id_token": idToken(t, test.key, validClaims())}),
			})

			profile, err := provider.Exchange(t.Context(), oidcExchange)

			require.NoError(t, err)
			assert.Equal(t, oauth.Profile{ID: "user-1234", Email: "bob@example.com", EmailVerified: true}, profile)
			assert.Zero(t, fake.requestsTo("/realms/acme/userinfo"), "the ID token already carries the address")
		})
	}
}

func TestOIDCExchangeAuthenticatesAsTheProviderAsks(t *testing.T) {
	tests := []struct {
		name             string
		methods          any
		expectBasicAuth  bool
		expectFormSecret string
	}{
		{name: "nothing advertised: client_secret_basic", methods: nil, expectBasicAuth: true},
		{name: "both advertised: client_secret_basic", methods: []string{"client_secret_post", "client_secret_basic"}, expectBasicAuth: true},
		{name: "only client_secret_post", methods: []string{"client_secret_post", "private_key_jwt"}, expectFormSecret: "client-secret"},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			provider, fake, _ := newOIDC(t, map[string]fakeResponse{
				"/realms/acme/.well-known/openid-configuration": discoveryResponse(t, map[string]any{"token_endpoint_auth_methods_supported": test.methods}),
				"/realms/acme/token":                            tokenResponse(t, map[string]any{"id_token": idToken(t, rsaSigningKey(t, "key-1"), validClaims())}),
			})

			_, err := provider.Exchange(t.Context(), oidcExchange)

			require.NoError(t, err)
			tokenRequest := fake.requests[1]
			form := fake.forms[1]
			clientID, secret, hasBasicAuth := tokenRequest.BasicAuth()
			assert.Equal(t, test.expectBasicAuth, hasBasicAuth)
			if hasBasicAuth {
				assert.Equal(t, "client-id", clientID)
				assert.Equal(t, "client-secret", secret)
			}
			assert.Equal(t, test.expectFormSecret, form.Get("client_secret"))
			assert.Equal(t, "provider-code", form.Get("code"))
			assert.Equal(t, "our-verifier", form.Get("code_verifier"))
			assert.Equal(t, callbackURL, form.Get("redirect_uri"))
		})
	}
}

func TestOIDCExchangeRefusesAnInvalidIDToken(t *testing.T) {
	_, ecSigner, _ := testKeys(t)
	key := rsaSigningKey(t, "key-1")
	with := func(changes jwt.MapClaims) jwt.MapClaims {
		claims := validClaims()
		for name, value := range changes {
			if value == nil {
				delete(claims, name)
			} else {
				claims[name] = value
			}
		}
		return claims
	}
	signed := func(claims jwt.MapClaims) string { return idToken(t, key, claims) }
	hmacToken := func() string {
		token := jwt.NewWithClaims(jwt.SigningMethodHS256, validClaims())
		token.Header["kid"] = "key-1"
		signedToken, err := token.SignedString([]byte("client-secret"))
		require.NoError(t, err)
		return signedToken
	}
	unsignedToken := func() string {
		signedToken, err := jwt.NewWithClaims(jwt.SigningMethodNone, validClaims()).SignedString(jwt.UnsafeAllowNoneSignatureType)
		require.NoError(t, err)
		return signedToken
	}

	tests := []struct {
		name    string
		idToken string
	}{
		{name: "another nonce", idToken: signed(with(jwt.MapClaims{"nonce": "another-sign-in"}))},
		{name: "no nonce", idToken: signed(with(jwt.MapClaims{"nonce": nil}))},
		{name: "another audience", idToken: signed(with(jwt.MapClaims{"aud": "another-client"}))},
		{name: "another issuer", idToken: signed(with(jwt.MapClaims{"iss": "https://evil.example.net"}))},
		{name: "expired", idToken: signed(with(jwt.MapClaims{"exp": oidcNow.Add(-2 * time.Minute).Unix()}))},
		{name: "no expiry", idToken: signed(with(jwt.MapClaims{"exp": nil}))},
		{name: "issued in the future", idToken: signed(with(jwt.MapClaims{"iat": oidcNow.Add(10 * time.Minute).Unix()}))},
		{name: "no subject", idToken: signed(with(jwt.MapClaims{"sub": nil}))},
		{name: "authorized party is another client", idToken: signed(with(jwt.MapClaims{"azp": "another-client"}))},
		{name: "several audiences without authorized party", idToken: signed(with(jwt.MapClaims{"aud": []string{"client-id", "another-client"}}))},
		{name: "signed by a key outside the key set", idToken: idToken(t, signingKey{id: "key-1", method: jwt.SigningMethodES256, private: ecSigner}, validClaims())},
		{name: "signed with the client secret", idToken: hmacToken()},
		{name: "not signed", idToken: unsignedToken()},
		{name: "not a JWT", idToken: "not-a-jwt"},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			provider, _, _ := newOIDC(t, map[string]fakeResponse{
				"/realms/acme/token": tokenResponse(t, map[string]any{"access_token": "provider-token", "id_token": test.idToken}),
			})

			_, err := provider.Exchange(t.Context(), oidcExchange)

			require.ErrorContains(t, err, "check acme ID token")
		})
	}
}

func TestOIDCExchangeAcceptsSeveralAudiencesWithItselfAsAuthorizedParty(t *testing.T) {
	claims := validClaims()
	claims["aud"] = []string{"client-id", "another-client"}
	claims["azp"] = "client-id"
	provider, _, _ := newOIDC(t, map[string]fakeResponse{
		"/realms/acme/token": tokenResponse(t, map[string]any{"id_token": idToken(t, rsaSigningKey(t, "key-1"), claims)}),
	})

	profile, err := provider.Exchange(t.Context(), oidcExchange)

	require.NoError(t, err)
	assert.Equal(t, "user-1234", profile.ID)
}

func TestOIDCExchangeFailsWithoutAnIDToken(t *testing.T) {
	tests := []struct {
		name  string
		token fakeResponse
	}{
		{name: "access token only", token: fakeResponse{status: http.StatusOK, body: `{"access_token":"provider-token"}`}},
		{name: "error status", token: fakeResponse{status: http.StatusBadRequest, body: `{"error":"invalid_grant"}`}},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			provider, _, _ := newOIDC(t, map[string]fakeResponse{"/realms/acme/token": test.token})

			_, err := provider.Exchange(t.Context(), oidcExchange)

			require.ErrorContains(t, err, "exchange acme code")
		})
	}
}

func TestOIDCExchangeReadsTheAddressFromUserinfoWhenTheIDTokenHasNone(t *testing.T) {
	claims := validClaims()
	delete(claims, "email")
	delete(claims, "email_verified")
	provider, fake, _ := newOIDC(t, map[string]fakeResponse{
		"/realms/acme/token":    tokenResponse(t, map[string]any{"access_token": "provider-token", "id_token": idToken(t, rsaSigningKey(t, "key-1"), claims)}),
		"/realms/acme/userinfo": {status: http.StatusOK, body: `{"sub":"user-1234","email":"bob@example.com","email_verified":"true"}`},
	})

	profile, err := provider.Exchange(t.Context(), oidcExchange)

	require.NoError(t, err)
	assert.Equal(t, oauth.Profile{ID: "user-1234", Email: "bob@example.com", EmailVerified: true}, profile)
	require.Equal(t, 1, fake.requestsTo("/realms/acme/userinfo"))
	assert.Equal(t, "Bearer provider-token", fake.requests[len(fake.requests)-1].Header.Get("Authorization"))
}

func TestOIDCExchangeRefusesUserinfoAboutAnotherAccount(t *testing.T) {
	claims := validClaims()
	delete(claims, "email")
	provider, _, _ := newOIDC(t, map[string]fakeResponse{
		"/realms/acme/token":    tokenResponse(t, map[string]any{"access_token": "provider-token", "id_token": idToken(t, rsaSigningKey(t, "key-1"), claims)}),
		"/realms/acme/userinfo": {status: http.StatusOK, body: `{"sub":"someone-else","email":"alice@example.com","email_verified":true}`},
	})

	_, err := provider.Exchange(t.Context(), oidcExchange)

	require.ErrorContains(t, err, "subject differs")
}

func TestOIDCReadsTheKeySetAgainWhenTheProviderRotatesItsKeys(t *testing.T) {
	_, ecSigner, _ := testKeys(t)
	oldKey := rsaSigningKey(t, "key-1")
	newKey := signingKey{id: "key-2", method: jwt.SigningMethodES256, private: ecSigner}
	provider, fake, clock := newOIDC(t, map[string]fakeResponse{
		"/realms/acme/token": tokenResponse(t, map[string]any{"id_token": idToken(t, oldKey, validClaims())}),
	})
	_, err := provider.Exchange(t.Context(), oidcExchange)
	require.NoError(t, err)

	fake.set("/realms/acme/jwks", keySet(t, newKey.jwk(t)))
	fake.set("/realms/acme/token", tokenResponse(t, map[string]any{"id_token": idToken(t, newKey, validClaims())}))
	_, tooSoonErr := provider.Exchange(t.Context(), oidcExchange)
	clock.advance(2 * time.Minute)
	_, rotatedErr := provider.Exchange(t.Context(), oidcExchange)

	require.Error(t, tooSoonErr, "an unknown key ID reads the key set at most once a minute")
	require.NoError(t, rotatedErr)
	assert.Equal(t, 2, fake.requestsTo("/realms/acme/jwks"))
}

func TestOIDCRefusesAnUnsafeDiscoveryDocument(t *testing.T) {
	tests := []struct {
		name      string
		overrides map[string]any
		expected  string
	}{
		{name: "another issuer", overrides: map[string]any{"issuer": "https://evil.example.net"}, expected: "names issuer"},
		{name: "token endpoint over http", overrides: map[string]any{"token_endpoint": "http://idp.example.com/token"}, expected: "token_endpoint must be an https URL"}, //nolint:gosec // G101: a test endpoint URL, not a credential
		{name: "no key set", overrides: map[string]any{"jwks_uri": nil}, expected: "jwks_uri must be an https URL"},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			provider, _, _ := newOIDC(t, map[string]fakeResponse{
				"/realms/acme/.well-known/openid-configuration": discoveryResponse(t, test.overrides),
			})

			_, err := provider.AuthorizationURL(t.Context(), oauth.AuthorizationRequest{State: "s", CodeChallenge: "c", Nonce: testNonce, RedirectURI: callbackURL})

			require.ErrorContains(t, err, test.expected)
		})
	}
}

func TestOIDCKeepsItsDiscoveryDocumentWhileTheProviderIsUnreachable(t *testing.T) {
	provider, fake, clock := newOIDC(t, map[string]fakeResponse{
		"/realms/acme/token": tokenResponse(t, map[string]any{"id_token": idToken(t, rsaSigningKey(t, "key-1"), validClaims())}),
	})
	_, err := provider.Exchange(t.Context(), oidcExchange)
	require.NoError(t, err)

	clock.advance(2 * time.Hour)
	laterClaims := validClaims()
	laterClaims["iat"] = clock.Now().Add(-time.Minute).Unix()
	laterClaims["exp"] = clock.Now().Add(5 * time.Minute).Unix()
	fake.set("/realms/acme/.well-known/openid-configuration", fakeResponse{status: http.StatusServiceUnavailable})
	fake.set("/realms/acme/jwks", fakeResponse{status: http.StatusServiceUnavailable})
	fake.set("/realms/acme/token", tokenResponse(t, map[string]any{"id_token": idToken(t, rsaSigningKey(t, "key-1"), laterClaims)}))
	_, err = provider.Exchange(t.Context(), oidcExchange)

	require.NoError(t, err, "the previous discovery document and key set are still used")
	assert.Equal(t, 2, fake.requestsTo("/realms/acme/.well-known/openid-configuration"))
	assert.Equal(t, 2, fake.requestsTo("/realms/acme/jwks"))
}

func TestOIDCFailsWhenTheProviderWasNeverReachable(t *testing.T) {
	provider, _, _ := newOIDC(t, map[string]fakeResponse{
		"/realms/acme/.well-known/openid-configuration": {status: http.StatusServiceUnavailable},
	})

	_, err := provider.AuthorizationURL(t.Context(), oauth.AuthorizationRequest{State: "s", CodeChallenge: "c", Nonce: testNonce, RedirectURI: callbackURL})

	require.ErrorContains(t, err, "discover acme")
}

func TestOIDCSkipsKeysItCannotUse(t *testing.T) {
	_, ecSigner, _ := testKeys(t)
	weakKey, err := rsa.GenerateKey(rand.Reader, 1024) //nolint:gosec // G403: a deliberately weak key, which must be refused
	require.NoError(t, err)
	usable := signingKey{id: "good", method: jwt.SigningMethodES256, private: ecSigner}
	weak := signingKey{id: "weak", method: jwt.SigningMethodRS256, private: weakKey}
	offCurve := usable.jwk(t)
	offCurve["kid"] = "off-curve"
	offCurve["y"] = base64.RawURLEncoding.EncodeToString([]byte{1, 2, 3})
	encryption := rsaSigningKey(t, "encryption").jwk(t)
	encryption["use"] = "enc"
	jwks := keySet(t, weak.jwk(t), offCurve, encryption, map[string]any{"kty": "oct", "kid": "secret", "k": "c2VjcmV0"}, usable.jwk(t))

	tests := []struct {
		name      string
		key       signingKey
		expectErr bool
	}{
		{name: "usable key", key: usable},
		{name: "RSA key under 2048 bits", key: weak, expectErr: true},
		{name: "EC key off its curve", key: signingKey{id: "off-curve", method: jwt.SigningMethodES256, private: ecSigner}, expectErr: true},
		{name: "encryption key", key: signingKey{id: "encryption", method: jwt.SigningMethodRS256, private: rsaSigningKey(t, "").private}, expectErr: true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			provider, _, _ := newOIDC(t, map[string]fakeResponse{
				"/realms/acme/jwks":  jwks,
				"/realms/acme/token": tokenResponse(t, map[string]any{"id_token": idToken(t, test.key, validClaims())}),
			})

			_, err := provider.Exchange(t.Context(), oidcExchange)

			if test.expectErr {
				require.ErrorContains(t, err, "no signing key")
			} else {
				require.NoError(t, err)
			}
		})
	}
}

func TestSecureURL(t *testing.T) {
	tests := []struct {
		url    string
		secure bool
	}{
		{url: "https://idp.example.com/realms/acme", secure: true},
		{url: "http://localhost:8080/realms/acme", secure: true},
		{url: "http://127.0.0.1:8080/", secure: true},
		{url: "http://[::1]:8080/", secure: true},
		{url: "http://idp.example.com/", secure: false},
		{url: "http://localhost.example.com/", secure: false},
		{url: "https://user@idp.example.com/", secure: false},
		{url: "https://idp.example.com/#fragment", secure: false},
		{url: "/realms/acme", secure: false},
		{url: "", secure: false},
	}

	for _, test := range tests {
		t.Run(test.url, func(t *testing.T) {
			assert.Equal(t, test.secure, oauth.SecureURL(test.url))
		})
	}
}
