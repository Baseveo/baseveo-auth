package accesstoken_test

import (
	"math/rand/v2"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/baseveo/baseveo-auth/internal/accesstoken"
	basetoken "github.com/baseveo/baseveo-go/accesstoken"
)

const (
	issuer   = "baseveo-auth-test"
	lifetime = 15 * time.Minute
)

var (
	issuedAt = time.Date(2026, time.December, 4, 10, 0, 0, 0, time.UTC)
	alice    = accesstoken.Subject{UserID: "user-1", Email: "alice@example.com", SessionID: "session-1"}
)

func at(moment time.Time) func() time.Time {
	return func() time.Time { return moment }
}

// signingKey derives a key from seed, so tests get the same key every run.
func signingKey(t *testing.T, seed byte) *basetoken.PrivateKey {
	t.Helper()
	key, err := basetoken.GenerateKey(rand.NewChaCha8([32]byte{seed}))
	require.NoError(t, err)
	return key
}

func newIssuer(t *testing.T, key *basetoken.PrivateKey, issuerName string, now time.Time, otherKeys ...*basetoken.PublicKey) *accesstoken.Issuer {
	t.Helper()
	tokens, err := accesstoken.NewIssuer(key, otherKeys, issuerName, lifetime, at(now))
	require.NoError(t, err)
	return tokens
}

func TestVerifiedTokenCarriesTheSubject(t *testing.T) {
	tokens := newIssuer(t, signingKey(t, 1), issuer, issuedAt)
	token, err := tokens.Issue(alice)
	require.NoError(t, err)

	claims, err := tokens.Verify(token.Value)

	require.NoError(t, err)
	assert.Equal(t, "user-1", claims.Subject)
	assert.Equal(t, "alice@example.com", claims.Email)
	assert.Equal(t, "session-1", claims.SessionID)
	assert.Equal(t, accesstoken.Role, claims.Role)
	assert.Equal(t, issuedAt.Add(lifetime), token.ExpiresAt)
}

func TestVerifiedTokenCarriesTheAssuranceOfTheSession(t *testing.T) {
	tokens := newIssuer(t, signingKey(t, 1), issuer, issuedAt)
	subject := alice
	subject.AAL, subject.IsAnonymous = "aal2", true
	subject.Methods = []accesstoken.Method{{Method: "password", Timestamp: 100}, {Method: "totp", Timestamp: 200}}
	token, err := tokens.Issue(subject)
	require.NoError(t, err)

	claims, err := tokens.Verify(token.Value)

	require.NoError(t, err)
	assert.Equal(t, "aal2", claims.AAL)
	assert.Equal(t, subject.Methods, claims.AMR)
	assert.True(t, claims.IsAnonymous)
}

func TestIssuedTokensUseTheHybridSignature(t *testing.T) {
	key := signingKey(t, 1)
	token, err := newIssuer(t, key, issuer, issuedAt).Issue(alice)
	require.NoError(t, err)

	parsed, _, err := jwt.NewParser().ParseUnverified(token.Value, &accesstoken.Claims{})

	require.NoError(t, err)
	assert.Equal(t, basetoken.Algorithm, parsed.Header["alg"])
	assert.Equal(t, key.ID(), parsed.Header["kid"])
}

func TestVerifyAcceptsATokenSignedWithAPreviousKeyStillListed(t *testing.T) {
	previousKey := signingKey(t, 1)
	currentKey := signingKey(t, 2)
	token, err := newIssuer(t, previousKey, issuer, issuedAt).Issue(alice)
	require.NoError(t, err)

	_, err = newIssuer(t, currentKey, issuer, issuedAt, previousKey.Public()).Verify(token.Value)

	require.NoError(t, err)
}

func TestVerifyRejectsUntrustedTokens(t *testing.T) {
	key := signingKey(t, 1)
	tests := []struct {
		name     string
		issuer   *accesstoken.Issuer
		verifier *accesstoken.Issuer
	}{
		{
			name:     "expired",
			issuer:   newIssuer(t, key, issuer, issuedAt),
			verifier: newIssuer(t, key, issuer, issuedAt.Add(lifetime)),
		},
		{
			name:     "signed with another key",
			issuer:   newIssuer(t, signingKey(t, 2), issuer, issuedAt),
			verifier: newIssuer(t, key, issuer, issuedAt),
		},
		{
			name:     "from another issuer",
			issuer:   newIssuer(t, key, "someone-else", issuedAt),
			verifier: newIssuer(t, key, issuer, issuedAt),
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			token, err := test.issuer.Issue(alice)
			require.NoError(t, err)

			_, err = test.verifier.Verify(token.Value)

			require.ErrorIs(t, err, accesstoken.ErrInvalidToken)
		})
	}
}

// Tokens of the shared-secret era must stop working the moment the hybrid signature ships.
func TestVerifyRejectsHS256Tokens(t *testing.T) {
	tokens := newIssuer(t, signingKey(t, 1), issuer, issuedAt)
	legacy, err := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims{
		"sub": "user-1", "session_id": "session-1", "iss": issuer,
		"aud": accesstoken.Audience, "exp": issuedAt.Add(lifetime).Unix(),
	}).SignedString([]byte("test-secret-of-at-least-thirty-two-bytes"))
	require.NoError(t, err)

	_, err = tokens.Verify(legacy)

	require.ErrorIs(t, err, accesstoken.ErrInvalidToken)
}

func TestVerifyRejectsUnsignedTokens(t *testing.T) {
	tokens := newIssuer(t, signingKey(t, 1), issuer, issuedAt)
	unsigned, err := jwt.NewWithClaims(jwt.SigningMethodNone, jwt.MapClaims{
		"sub": "user-1", "session_id": "session-1", "iss": issuer,
		"aud": accesstoken.Audience, "exp": issuedAt.Add(lifetime).Unix(),
	}).SignedString(jwt.UnsafeAllowNoneSignatureType)
	require.NoError(t, err)

	_, err = tokens.Verify(unsigned)

	require.ErrorIs(t, err, accesstoken.ErrInvalidToken)
}

func TestVerifyRejectsTokensWithoutSession(t *testing.T) {
	tokens := newIssuer(t, signingKey(t, 1), issuer, issuedAt)
	token, err := tokens.Issue(accesstoken.Subject{UserID: "user-1", Email: "alice@example.com"})
	require.NoError(t, err)

	_, err = tokens.Verify(token.Value)

	require.ErrorIs(t, err, accesstoken.ErrInvalidToken)
}

func TestNewIssuerAcceptsTheSigningKeyAmongTheOtherKeys(t *testing.T) {
	key := signingKey(t, 1)

	_, err := accesstoken.NewIssuer(key, []*basetoken.PublicKey{key.Public()}, issuer, lifetime, at(issuedAt))

	require.NoError(t, err)
}

func TestNewIssuerRejectsAnotherKeyUnderTheSigningKeyID(t *testing.T) {
	key := signingKey(t, 1)
	impostor, err := basetoken.ParsePublicKey(key.ID() + signingKey(t, 2).Public().Encode()[len(signingKey(t, 2).ID()):])
	require.NoError(t, err)

	_, err = accesstoken.NewIssuer(key, []*basetoken.PublicKey{impostor}, issuer, lifetime, at(issuedAt))

	require.ErrorIs(t, err, basetoken.ErrInvalidKey)
}

func TestPublicKeysListTheSigningKeyFirstThenTheOthers(t *testing.T) {
	key := signingKey(t, 1)
	previous := signingKey(t, 2).Public()

	keys := newIssuer(t, key, issuer, issuedAt, previous).PublicKeys()

	require.Len(t, keys, 2)
	assert.Equal(t, key.ID(), keys[0].ID())
	assert.Equal(t, previous.ID(), keys[1].ID())
}
