package account_test

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/marcforlacroix/baseforge-auth/internal/account"
)

const (
	aliceEmail    = "alice@example.com"
	alicePassword = "correct horse battery staple"
)

func TestSignUpOpensASessionForTheNewUser(t *testing.T) {
	fixture := newFixture(t)

	signedIn, err := fixture.service.SignUp(t.Context(), aliceEmail, alicePassword)

	require.NoError(t, err)
	assert.Equal(t, aliceEmail, signedIn.User.Email)
	assert.NotEmpty(t, signedIn.RefreshToken)
	claims, err := fixture.accessTokens.Verify(signedIn.AccessToken)
	require.NoError(t, err)
	assert.Equal(t, signedIn.User.ID, claims.Subject)
}

func TestSignUpStoresEmailInLowercase(t *testing.T) {
	fixture := newFixture(t)

	signedIn, err := fixture.service.SignUp(t.Context(), "  Alice@Example.COM ", alicePassword)

	require.NoError(t, err)
	assert.Equal(t, aliceEmail, signedIn.User.Email)
}

func TestSignUpRejectsAnAlreadyRegisteredEmail(t *testing.T) {
	fixture := newFixture(t)
	_, err := fixture.service.SignUp(t.Context(), aliceEmail, alicePassword)
	require.NoError(t, err)

	_, err = fixture.service.SignUp(t.Context(), "ALICE@example.com", "another long password")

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

			_, err := fixture.service.SignUp(t.Context(), test.email, alicePassword)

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

			_, err := fixture.service.SignUp(t.Context(), aliceEmail, test.password)

			require.ErrorIs(t, err, account.ErrWeakPassword)
		})
	}
}

func TestSignInWithTheRightPasswordOpensANewSession(t *testing.T) {
	fixture := newFixture(t)
	signedUp, err := fixture.service.SignUp(t.Context(), aliceEmail, alicePassword)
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
			_, err := fixture.service.SignUp(t.Context(), aliceEmail, alicePassword)
			require.NoError(t, err)

			_, err = fixture.service.SignInWithPassword(t.Context(), test.email, test.password)

			require.ErrorIs(t, err, account.ErrInvalidCredentials)
		})
	}
}

func TestRefreshIssuesNewTokensInTheSameSession(t *testing.T) {
	fixture := newFixture(t)
	signedUp, err := fixture.service.SignUp(t.Context(), aliceEmail, alicePassword)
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
	signedUp, err := fixture.service.SignUp(t.Context(), aliceEmail, alicePassword)
	require.NoError(t, err)
	refreshed, err := fixture.service.Refresh(t.Context(), signedUp.RefreshToken)
	require.NoError(t, err)

	_, reuseErr := fixture.service.Refresh(t.Context(), signedUp.RefreshToken)
	_, latestErr := fixture.service.Refresh(t.Context(), refreshed.RefreshToken)

	require.ErrorIs(t, reuseErr, account.ErrInvalidRefreshToken)
	require.ErrorIs(t, latestErr, account.ErrInvalidRefreshToken)
}

func TestRefreshRejectsAnExpiredRefreshToken(t *testing.T) {
	fixture := newFixture(t)
	signedUp, err := fixture.service.SignUp(t.Context(), aliceEmail, alicePassword)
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
	signedUp, err := fixture.service.SignUp(t.Context(), aliceEmail, alicePassword)
	require.NoError(t, err)
	claims, err := fixture.accessTokens.Verify(signedUp.AccessToken)
	require.NoError(t, err)

	require.NoError(t, fixture.service.SignOut(t.Context(), claims.SessionID))
	_, err = fixture.service.Refresh(t.Context(), signedUp.RefreshToken)

	require.ErrorIs(t, err, account.ErrInvalidRefreshToken)
}
