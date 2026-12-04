package accesstoken_test

import (
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/marcforlacroix/baseforge-auth/internal/accesstoken"
)

const (
	secret   = "test-secret-of-at-least-thirty-two-bytes"
	issuer   = "baseforge-auth-test"
	lifetime = 15 * time.Minute
)

var (
	issuedAt = time.Date(2026, time.December, 4, 10, 0, 0, 0, time.UTC)
	alice    = accesstoken.Subject{UserID: "user-1", Email: "alice@example.com", SessionID: "session-1"}
)

func at(moment time.Time) func() time.Time {
	return func() time.Time { return moment }
}

func TestVerifiedTokenCarriesTheSubject(t *testing.T) {
	tokens := accesstoken.NewIssuer([]byte(secret), issuer, lifetime, at(issuedAt))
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

func TestVerifyRejectsUntrustedTokens(t *testing.T) {
	tests := []struct {
		name     string
		issuer   *accesstoken.Issuer
		verifier *accesstoken.Issuer
	}{
		{
			name:     "expired",
			issuer:   accesstoken.NewIssuer([]byte(secret), issuer, lifetime, at(issuedAt)),
			verifier: accesstoken.NewIssuer([]byte(secret), issuer, lifetime, at(issuedAt.Add(lifetime))),
		},
		{
			name:     "signed with another secret",
			issuer:   accesstoken.NewIssuer([]byte("another-secret-of-at-least-32-bytes!"), issuer, lifetime, at(issuedAt)),
			verifier: accesstoken.NewIssuer([]byte(secret), issuer, lifetime, at(issuedAt)),
		},
		{
			name:     "from another issuer",
			issuer:   accesstoken.NewIssuer([]byte(secret), "someone-else", lifetime, at(issuedAt)),
			verifier: accesstoken.NewIssuer([]byte(secret), issuer, lifetime, at(issuedAt)),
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

func TestVerifyRejectsUnsignedTokens(t *testing.T) {
	tokens := accesstoken.NewIssuer([]byte(secret), issuer, lifetime, at(issuedAt))
	unsigned, err := jwt.NewWithClaims(jwt.SigningMethodNone, jwt.MapClaims{
		"sub": "user-1", "session_id": "session-1", "iss": issuer,
		"aud": accesstoken.Audience, "exp": issuedAt.Add(lifetime).Unix(),
	}).SignedString(jwt.UnsafeAllowNoneSignatureType)
	require.NoError(t, err)

	_, err = tokens.Verify(unsigned)

	require.ErrorIs(t, err, accesstoken.ErrInvalidToken)
}

func TestVerifyRejectsTokensWithoutSession(t *testing.T) {
	tokens := accesstoken.NewIssuer([]byte(secret), issuer, lifetime, at(issuedAt))
	token, err := tokens.Issue(accesstoken.Subject{UserID: "user-1", Email: "alice@example.com"})
	require.NoError(t, err)

	_, err = tokens.Verify(token.Value)

	require.ErrorIs(t, err, accesstoken.ErrInvalidToken)
}
