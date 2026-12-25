package account_test

import (
	"errors"
	"math/rand/v2"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/baseveo/baseveo-auth/internal/accesstoken"
	"github.com/baseveo/baseveo-auth/internal/account"
	"github.com/baseveo/baseveo-auth/internal/password"
)

const (
	aliceEmail    = "alice@example.com"
	alicePassword = "correct horse battery staple"
)

func TestNewServiceRefusesAPasswordMinLengthOutOfRange(t *testing.T) {
	for _, length := range []int{-1, 7, 65} {
		dependencies := account.Dependencies{
			PasswordHasher:    password.NewHasher(cheapHashing, rand.NewChaCha8([32]byte{1}), 1),
			PasswordMinLength: length,
		}

		_, err := account.NewService(dependencies)

		require.ErrorContains(t, err, "outside 8 to 64", "length %d", length)
	}
}

func TestSignUpOpensASessionForTheNewUser(t *testing.T) {
	fixture := newFixture(t)

	signedIn, err := fixture.signUp(t, aliceEmail, alicePassword)

	require.NoError(t, err)
	assert.Equal(t, aliceEmail, signedIn.User.Email)
	assert.NotEmpty(t, signedIn.RefreshToken)
	claims, err := fixture.accessTokens.Verify(signedIn.AccessToken)
	require.NoError(t, err)
	assert.Equal(t, signedIn.User.ID, claims.Subject)
}

func TestSignUpStoresEmailInLowercase(t *testing.T) {
	fixture := newFixture(t)

	signedIn, err := fixture.signUp(t, "  Alice@Example.COM ", alicePassword)

	require.NoError(t, err)
	assert.Equal(t, aliceEmail, signedIn.User.Email)
}

func TestSignUpRejectsAnAlreadyRegisteredEmail(t *testing.T) {
	fixture := newFixture(t)
	_, err := fixture.signUp(t, aliceEmail, alicePassword)
	require.NoError(t, err)

	_, err = fixture.signUp(t, "ALICE@example.com", "another long password")

	require.ErrorIs(t, err, account.ErrEmailTaken)
}

func TestSignUpRejectsInvalidEmails(t *testing.T) {
	tests := []struct {
		name  string
		email string
	}{
		{name: "empty", email: ""},
		{name: "no at sign", email: "alice.example.com"},
		{name: "display name form", email: "Alice <alice@example.com>"},
		{name: "longer than 254 characters", email: strings.Repeat("a", 250) + "@example.com"},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			fixture := newFixture(t)

			_, err := fixture.signUp(t, test.email, alicePassword)

			require.ErrorIs(t, err, account.ErrInvalidEmail)
		})
	}
}

func TestSignUpRejectsWeakPasswords(t *testing.T) {
	tests := []struct {
		name     string
		password string
	}{
		{name: "fewer than 8 characters", password: "short"},
		{name: "more than 256 bytes", password: strings.Repeat("p", 257)},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			fixture := newFixture(t)

			_, err := fixture.signUp(t, aliceEmail, test.password)

			require.ErrorIs(t, err, account.ErrWeakPassword)
		})
	}
}

func TestSignInWithTheRightPasswordOpensANewSession(t *testing.T) {
	fixture := newFixture(t)
	signedUp, err := fixture.signUp(t, aliceEmail, alicePassword)
	require.NoError(t, err)

	signedIn, err := fixture.service.SignInWithPassword(t.Context(), "Alice@Example.com", alicePassword)

	require.NoError(t, err)
	assert.Equal(t, signedUp.User.ID, signedIn.User.ID)
	assert.NotEqual(t, signedUp.RefreshToken, signedIn.RefreshToken)
}

func TestSignInGivesTheSameErrorForWrongPasswordAndUnknownEmail(t *testing.T) {
	tests := []struct {
		name     string
		email    string
		password string
	}{
		{name: "wrong password", email: aliceEmail, password: "wrong password"},
		{name: "unknown email", email: "bob@example.com", password: alicePassword},
		{name: "malformed email", email: "not an email", password: alicePassword},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			fixture := newFixture(t)
			_, err := fixture.signUp(t, aliceEmail, alicePassword)
			require.NoError(t, err)

			_, err = fixture.service.SignInWithPassword(t.Context(), test.email, test.password)

			require.ErrorIs(t, err, account.ErrInvalidCredentials)
		})
	}
}

func TestRefreshIssuesNewTokensInTheSameSession(t *testing.T) {
	fixture := newFixture(t)
	signedUp, err := fixture.signUp(t, aliceEmail, alicePassword)
	require.NoError(t, err)
	firstClaims, err := fixture.accessTokens.Verify(signedUp.AccessToken)
	require.NoError(t, err)

	refreshed, err := fixture.service.Refresh(t.Context(), signedUp.RefreshToken)

	require.NoError(t, err)
	assert.NotEqual(t, signedUp.RefreshToken, refreshed.RefreshToken)
	refreshedClaims, err := fixture.accessTokens.Verify(refreshed.AccessToken)
	require.NoError(t, err)
	assert.Equal(t, firstClaims.SessionID, refreshedClaims.SessionID)
}

func TestReusingARefreshTokenRevokesTheWholeSession(t *testing.T) {
	fixture := newFixture(t)
	signedUp, err := fixture.signUp(t, aliceEmail, alicePassword)
	require.NoError(t, err)
	refreshed, err := fixture.service.Refresh(t.Context(), signedUp.RefreshToken)
	require.NoError(t, err)

	_, reuseErr := fixture.service.Refresh(t.Context(), signedUp.RefreshToken)
	_, latestErr := fixture.service.Refresh(t.Context(), refreshed.RefreshToken)

	require.ErrorIs(t, reuseErr, account.ErrInvalidRefreshToken)
	require.ErrorIs(t, latestErr, account.ErrInvalidRefreshToken)
}

// failingIssuer signs access tokens until failing is set.
type failingIssuer struct {
	account.AccessTokenIssuer
	failing bool
}

func (issuer *failingIssuer) Issue(subject accesstoken.Subject) (accesstoken.Token, error) {
	if issuer.failing {
		return accesstoken.Token{}, errors.New("no signature")
	}
	return issuer.AccessTokenIssuer.Issue(subject)
}

func TestARefreshThatCannotSignAnAccessTokenKeepsTheRefreshToken(t *testing.T) {
	var issuer *failingIssuer
	fixture := newFixtureWith(t, emailOff, func(dependencies *account.Dependencies) {
		issuer = &failingIssuer{AccessTokenIssuer: dependencies.AccessTokens}
		dependencies.AccessTokens = issuer
	})
	signedUp, err := fixture.signUp(t, aliceEmail, alicePassword)
	require.NoError(t, err)

	issuer.failing = true
	_, failedErr := fixture.service.Refresh(t.Context(), signedUp.RefreshToken)
	issuer.failing = false
	_, retryErr := fixture.service.Refresh(t.Context(), signedUp.RefreshToken)

	require.Error(t, failedErr)
	require.NoError(t, retryErr)
}

func TestRefreshRejectsAnExpiredRefreshToken(t *testing.T) {
	fixture := newFixture(t)
	signedUp, err := fixture.signUp(t, aliceEmail, alicePassword)
	require.NoError(t, err)
	fixture.clock.Advance(testRefreshTokenLifetime)

	_, err = fixture.service.Refresh(t.Context(), signedUp.RefreshToken)

	require.ErrorIs(t, err, account.ErrInvalidRefreshToken)
}

func TestRefreshRejectsAnUnknownRefreshToken(t *testing.T) {
	fixture := newFixture(t)

	_, err := fixture.service.Refresh(t.Context(), "never-issued")

	require.ErrorIs(t, err, account.ErrInvalidRefreshToken)
}

func TestSignOutEndsTheSession(t *testing.T) {
	fixture := newFixture(t)
	signedUp, err := fixture.signUp(t, aliceEmail, alicePassword)
	require.NoError(t, err)
	claims, err := fixture.accessTokens.Verify(signedUp.AccessToken)
	require.NoError(t, err)

	require.NoError(t, fixture.service.SignOut(t.Context(), claims.Subject, claims.SessionID, account.SignOutLocal))
	_, err = fixture.service.Refresh(t.Context(), signedUp.RefreshToken)

	require.ErrorIs(t, err, account.ErrInvalidRefreshToken)
}

// olderHashing stands for the parameters of an earlier release, before a cost increase.
var olderHashing = password.Parameters{Memory: 32, Iterations: 1, Parallelism: 1, SaltLength: 16, KeyLength: 32}

// signUpWithOlderHash signs Alice up, then stores her password as an earlier release would have.
func signUpWithOlderHash(t *testing.T, fixture fixture) {
	t.Helper()
	signedUp, err := fixture.signUp(t, aliceEmail, alicePassword)
	require.NoError(t, err)
	olderHash, err := password.NewHasher(olderHashing, rand.NewChaCha8([32]byte{2}), 1).Hash(alicePassword)
	require.NoError(t, err)
	_, err = fixture.store.UpdateUser(t.Context(), signedUp.User.ID, func(stored *account.StoredUser) error {
		stored.PasswordHash = olderHash
		return nil
	}, fixture.clock.Now())
	require.NoError(t, err)
}

func TestSignInReplacesAPasswordHashMadeWithOlderParameters(t *testing.T) {
	fixture := newFixture(t)
	signUpWithOlderHash(t, fixture)

	_, err := fixture.service.SignInWithPassword(t.Context(), aliceEmail, alicePassword)

	require.NoError(t, err)
	stored, err := fixture.store.FindUserByEmail(t.Context(), aliceEmail)
	require.NoError(t, err)
	assert.Contains(t, stored.PasswordHash, "$m=64,t=1,p=1$")
}

func TestSignInStillAcceptsThePasswordAfterItsHashWasReplaced(t *testing.T) {
	fixture := newFixture(t)
	signUpWithOlderHash(t, fixture)
	_, err := fixture.service.SignInWithPassword(t.Context(), aliceEmail, alicePassword)
	require.NoError(t, err)

	_, err = fixture.service.SignInWithPassword(t.Context(), aliceEmail, alicePassword)

	require.NoError(t, err)
}

func TestSignInKeepsAPasswordHashMadeWithCurrentParameters(t *testing.T) {
	fixture := newFixture(t)
	_, err := fixture.signUp(t, aliceEmail, alicePassword)
	require.NoError(t, err)
	before, err := fixture.store.FindUserByEmail(t.Context(), aliceEmail)
	require.NoError(t, err)

	_, err = fixture.service.SignInWithPassword(t.Context(), aliceEmail, alicePassword)

	require.NoError(t, err)
	after, err := fixture.store.FindUserByEmail(t.Context(), aliceEmail)
	require.NoError(t, err)
	assert.Equal(t, before.PasswordHash, after.PasswordHash)
}
