package account_test

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"net/url"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/baseveo/baseveo-auth/internal/account"
	"github.com/baseveo/baseveo-auth/internal/oauth"
)

const (
	testPublicURL        = "https://api.example.com"
	testCallbackURL      = "https://api.example.com/auth/v1/callback"
	testCodeVerifier     = "the-application-code-verifier-of-at-least-43-characters"
	localDevelopmentSite = "http://localhost:3000"
	// mobileAppCallback and reverseDomainAppCallback are native application addresses (RFC 8252).
	mobileAppCallback        = "myapp://auth/callback"
	reverseDomainAppCallback = "com.example.app:/oauth"
)

// testCodeChallenge is the S256 challenge of testCodeVerifier.
var testCodeChallenge = func() string {
	sum := sha256.Sum256([]byte(testCodeVerifier))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}()

// fakeOAuthProvider returns a fixed profile and records what the service sent it.
type fakeOAuthProvider struct {
	mutex   sync.Mutex
	profile oauth.Profile
	err     error
	// authorizationErr makes AuthorizationURL fail, as when a provider cannot be discovered.
	authorizationErr error
	codeVerifiers    []string
	nonces           []string
	users            []string
	redirectURIs     []string
}

func (provider *fakeOAuthProvider) AuthorizationURL(_ context.Context, authorization oauth.AuthorizationRequest) (string, error) {
	if provider.authorizationErr != nil {
		return "", provider.authorizationErr
	}
	query := url.Values{
		"state": {authorization.State}, "code_challenge": {authorization.CodeChallenge},
		"nonce": {authorization.Nonce}, "redirect_uri": {authorization.RedirectURI},
	}
	return "https://provider.example.com/authorize?" + query.Encode(), nil
}

func (provider *fakeOAuthProvider) Exchange(_ context.Context, exchange oauth.CodeExchange) (oauth.Profile, error) {
	provider.mutex.Lock()
	defer provider.mutex.Unlock()
	provider.codeVerifiers = append(provider.codeVerifiers, exchange.CodeVerifier)
	provider.nonces = append(provider.nonces, exchange.Nonce)
	provider.users = append(provider.users, exchange.User)
	provider.redirectURIs = append(provider.redirectURIs, exchange.RedirectURI)
	return provider.profile, provider.err
}

// newFixtureWithOAuth builds a fixture with a fake "github" provider that signs in Bob. Each
// configure function can then change the dependencies before the service is built.
func newFixtureWithOAuth(t *testing.T, configure ...func(*account.Dependencies)) (fixture, *fakeOAuthProvider) {
	t.Helper()
	provider := &fakeOAuthProvider{profile: oauth.Profile{ID: "42", Email: "Bob@Example.com", EmailVerified: true}}
	fixture := newFixtureWith(t, emailOn, func(dependencies *account.Dependencies) {
		publicURL, err := url.Parse(testPublicURL)
		require.NoError(t, err)
		dependencies.PublicURL = publicURL
		for _, address := range []string{localDevelopmentSite, mobileAppCallback, reverseDomainAppCallback} {
			allowed, err := url.Parse(address)
			require.NoError(t, err)
			dependencies.AdditionalRedirectURLs = append(dependencies.AdditionalRedirectURLs, allowed)
		}
		dependencies.OAuthProviders = map[string]account.OAuthProvider{"github": provider}
		for _, change := range configure {
			change(dependencies)
		}
	})
	return fixture, provider
}

// startOAuth starts a GitHub sign-in back to the site and returns the state the provider received.
func startOAuth(t *testing.T, fixture fixture) string {
	t.Helper()
	providerURL, err := fixture.service.StartOAuth(t.Context(), account.OAuthStart{
		Provider: "github", CodeChallenge: testCodeChallenge, CodeChallengeMethod: "S256",
	})
	require.NoError(t, err)
	parsed, err := url.Parse(providerURL)
	require.NoError(t, err)
	return parsed.Query().Get("state")
}

// finishOAuth runs a whole GitHub sign-in and returns the authorization code given to the application.
func finishOAuth(t *testing.T, fixture fixture) string {
	t.Helper()
	applicationURL, err := fixture.service.FinishOAuth(t.Context(), account.OAuthCallback{State: startOAuth(t, fixture), Code: "provider-code"})
	require.NoError(t, err)
	parsed, err := url.Parse(applicationURL)
	require.NoError(t, err)
	return parsed.Query().Get("code")
}

// memoryOAuth holds the OAuth state of a memoryStore, behind the store's mutex.
type memoryOAuth struct {
	flows      map[string]account.OAuthFlow
	identities map[string]string
	authCodes  map[string]*memoryAuthCode
}

type memoryAuthCode struct {
	userID        string
	codeChallenge string
	expiresAt     time.Time
	used          bool
}

func newMemoryOAuth() memoryOAuth {
	return memoryOAuth{
		flows:      map[string]account.OAuthFlow{},
		identities: map[string]string{},
		authCodes:  map[string]*memoryAuthCode{},
	}
}

func identityKey(provider, providerUserID string) string {
	return provider + "\x00" + providerUserID
}

func (store *memoryStore) SaveOAuthFlow(_ context.Context, flow account.OAuthFlow) error {
	store.mutex.Lock()
	defer store.mutex.Unlock()
	store.oauth.flows[hex.EncodeToString(flow.StateHash)] = flow
	return nil
}

func (store *memoryStore) TakeOAuthFlow(_ context.Context, stateHash []byte, now time.Time) (account.OAuthFlow, error) {
	store.mutex.Lock()
	defer store.mutex.Unlock()
	key := hex.EncodeToString(stateHash)
	flow, found := store.oauth.flows[key]
	if !found || !now.Before(flow.ExpiresAt) {
		return account.OAuthFlow{}, account.ErrInvalidOAuthState
	}
	delete(store.oauth.flows, key)
	return flow, nil
}

func (store *memoryStore) SignInIdentity(_ context.Context, provider, providerUserID string, _ time.Time) (string, error) {
	store.mutex.Lock()
	defer store.mutex.Unlock()
	userID, found := store.oauth.identities[identityKey(provider, providerUserID)]
	if !found {
		return "", account.ErrUserNotFound
	}
	return userID, nil
}

func (store *memoryStore) LinkIdentity(_ context.Context, identity account.NewIdentity) error {
	store.mutex.Lock()
	defer store.mutex.Unlock()
	key := identityKey(identity.Provider, identity.ProviderUserID)
	if _, found := store.oauth.identities[key]; !found {
		store.oauth.identities[key] = identity.UserID
	}
	return nil
}

func (store *memoryStore) SaveAuthCode(_ context.Context, code account.NewAuthCode) error {
	store.mutex.Lock()
	defer store.mutex.Unlock()
	store.oauth.authCodes[hex.EncodeToString(code.Hash)] = &memoryAuthCode{
		userID: code.UserID, codeChallenge: code.CodeChallenge, expiresAt: code.ExpiresAt,
	}
	return nil
}

func (store *memoryStore) UseAuthCode(_ context.Context, hash []byte, usedAt time.Time) (account.UsedAuthCode, error) {
	store.mutex.Lock()
	defer store.mutex.Unlock()
	code, found := store.oauth.authCodes[hex.EncodeToString(hash)]
	if !found || code.used || !usedAt.Before(code.expiresAt) {
		return account.UsedAuthCode{}, account.ErrInvalidAuthCode
	}
	code.used = true
	return account.UsedAuthCode{UserID: code.userID, CodeChallenge: code.codeChallenge}, nil
}
