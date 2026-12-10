package account_test

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/baseveo/baseveo-auth/internal/account"
)

const newPassword = "a brand new long password"

// signUpAndReadLink signs Alice up with email on and returns the token of her confirmation link.
func signUpAndReadLink(t *testing.T, fixture fixture) string {
	t.Helper()
	_, err := fixture.service.SignUp(t.Context(), aliceEmail, alicePassword, nil, "")
	require.NoError(t, err)
	messages := fixture.mailer.messages()
	require.Len(t, messages, 1)
	_, token := linkToken(t, messages[0])
	return token
}

func TestSignUpEmailsAConfirmationLinkToTheApplication(t *testing.T) {
	fixture := newFixtureWithEmail(t, emailOn)

	_, err := fixture.service.SignUp(t.Context(), aliceEmail, alicePassword, nil, "")

	require.NoError(t, err)
	messages := fixture.mailer.messages()
	require.Len(t, messages, 1)
	assert.Equal(t, aliceEmail, messages[0].To)
	assert.Equal(t, "Confirm your email address", messages[0].Subject)
	assert.Contains(t, messages[0].Body, "https://app.example.com/auth/callback?lang=fr&token=")
	linkType, token := linkToken(t, messages[0])
	assert.Equal(t, "signup", linkType)
	assert.NotEmpty(t, token)
}

func TestSignUpSendsNoEmailWhenEmailIsOff(t *testing.T) {
	fixture := newFixture(t)

	_, err := fixture.signUp(t, aliceEmail, alicePassword)

	require.NoError(t, err)
	assert.Empty(t, fixture.mailer.messages())
}

func TestSignUpStillOpensASessionWhenConfirmationIsOptional(t *testing.T) {
	fixture := newFixtureWithEmail(t, emailOn)

	result, err := fixture.service.SignUp(t.Context(), aliceEmail, alicePassword, nil, "")

	require.NoError(t, err)
	assert.NotNil(t, result.Session)
}

func TestSignUpOpensNoSessionWhenConfirmationIsRequired(t *testing.T) {
	fixture := newFixtureWithEmail(t, emailConfirmationRequired)

	result, err := fixture.service.SignUp(t.Context(), aliceEmail, alicePassword, nil, "")

	require.NoError(t, err)
	assert.Nil(t, result.Session)
	assert.Len(t, fixture.mailer.messages(), 1)
}

func TestSignUpHidesAConfirmedAccountWhenConfirmationIsRequired(t *testing.T) {
	fixture := newFixtureWithEmail(t, emailConfirmationRequired)
	_, err := fixture.service.CreateUser(t.Context(), aliceEmail, alicePassword)
	require.NoError(t, err)

	result, err := fixture.service.SignUp(t.Context(), aliceEmail, "another long password", nil, "")

	require.NoError(t, err)
	assert.Nil(t, result.Session)
	assert.Empty(t, fixture.mailer.messages())
}

func TestSigningUpAgainResendsTheLinkOfAnUnconfirmedAccount(t *testing.T) {
	fixture := newFixtureWithEmail(t, emailConfirmationRequired)
	_, err := fixture.service.SignUp(t.Context(), aliceEmail, alicePassword, nil, "")
	require.NoError(t, err)
	fixture.clock.Advance(2 * time.Minute)

	_, err = fixture.service.SignUp(t.Context(), aliceEmail, alicePassword, nil, "")

	require.NoError(t, err)
	assert.Len(t, fixture.mailer.messages(), 2)
}

func TestSignInIsRefusedUntilTheEmailIsConfirmed(t *testing.T) {
	fixture := newFixtureWithEmail(t, emailConfirmationRequired)
	_, err := fixture.service.SignUp(t.Context(), aliceEmail, alicePassword, nil, "")
	require.NoError(t, err)

	_, err = fixture.service.SignInWithPassword(t.Context(), aliceEmail, alicePassword)

	require.ErrorIs(t, err, account.ErrEmailNotConfirmed)
}

func TestSignInWithAWrongPasswordDoesNotRevealAnUnconfirmedAccount(t *testing.T) {
	fixture := newFixtureWithEmail(t, emailConfirmationRequired)
	_, err := fixture.service.SignUp(t.Context(), aliceEmail, alicePassword, nil, "")
	require.NoError(t, err)

	_, err = fixture.service.SignInWithPassword(t.Context(), aliceEmail, "wrong password")

	require.ErrorIs(t, err, account.ErrInvalidCredentials)
}

func TestConfirmationLinkOpensASessionAndLetsTheUserSignIn(t *testing.T) {
	fixture := newFixtureWithEmail(t, emailConfirmationRequired)
	token := signUpAndReadLink(t, fixture)

	verified, err := fixture.service.Verify(t.Context(), account.PurposeEmailConfirmation, token)

	require.NoError(t, err)
	assert.Equal(t, aliceEmail, verified.User.Email)
	assert.Equal(t, fixture.clock.Now(), verified.User.EmailConfirmedAt)
	_, err = fixture.service.SignInWithPassword(t.Context(), aliceEmail, alicePassword)
	require.NoError(t, err)
}

func TestALinkWorksOnlyOnce(t *testing.T) {
	fixture := newFixtureWithEmail(t, emailOn)
	token := signUpAndReadLink(t, fixture)
	_, err := fixture.service.Verify(t.Context(), account.PurposeEmailConfirmation, token)
	require.NoError(t, err)

	_, err = fixture.service.Verify(t.Context(), account.PurposeEmailConfirmation, token)

	require.ErrorIs(t, err, account.ErrInvalidLink)
}

func TestAConfirmationLinkExpiresAfter24Hours(t *testing.T) {
	fixture := newFixtureWithEmail(t, emailOn)
	token := signUpAndReadLink(t, fixture)
	fixture.clock.Advance(24 * time.Hour)

	_, err := fixture.service.Verify(t.Context(), account.PurposeEmailConfirmation, token)

	require.ErrorIs(t, err, account.ErrInvalidLink)
}

func TestAConfirmationLinkCannotResetAPassword(t *testing.T) {
	fixture := newFixtureWithEmail(t, emailOn)
	token := signUpAndReadLink(t, fixture)

	_, err := fixture.service.Verify(t.Context(), account.PurposePasswordRecovery, token)

	require.ErrorIs(t, err, account.ErrInvalidLink)
}

func TestANewLinkMakesTheEarlierOneUnusable(t *testing.T) {
	fixture := newFixtureWithEmail(t, emailOn)
	earlierToken := signUpAndReadLink(t, fixture)
	fixture.clock.Advance(2 * time.Minute)
	require.NoError(t, fixture.service.ResendConfirmation(t.Context(), aliceEmail, ""))

	_, err := fixture.service.Verify(t.Context(), account.PurposeEmailConfirmation, earlierToken)

	require.ErrorIs(t, err, account.ErrInvalidLink)
}

func TestLinksAreEmailedAtMostOncePerMinute(t *testing.T) {
	fixture := newFixtureWithEmail(t, emailOn)
	signUpAndReadLink(t, fixture)
	fixture.clock.Advance(30 * time.Second)

	err := fixture.service.ResendConfirmation(t.Context(), aliceEmail, "")

	require.NoError(t, err)
	assert.Len(t, fixture.mailer.messages(), 1)
}

func TestResendingToAConfirmedAccountSendsNothing(t *testing.T) {
	fixture := newFixtureWithEmail(t, emailOn)
	_, err := fixture.service.CreateUser(t.Context(), aliceEmail, alicePassword)
	require.NoError(t, err)

	err = fixture.service.ResendConfirmation(t.Context(), aliceEmail, "")

	require.NoError(t, err)
	assert.Empty(t, fixture.mailer.messages())
}

func TestPasswordRecoveryEmailsAResetLink(t *testing.T) {
	fixture := newFixtureWithEmail(t, emailOn)
	_, err := fixture.service.CreateUser(t.Context(), aliceEmail, alicePassword)
	require.NoError(t, err)

	err = fixture.service.RequestPasswordRecovery(t.Context(), "Alice@Example.com", "")

	require.NoError(t, err)
	messages := fixture.mailer.messages()
	require.Len(t, messages, 1)
	assert.Equal(t, "Reset your password", messages[0].Subject)
	linkType, _ := linkToken(t, messages[0])
	assert.Equal(t, "recovery", linkType)
}

func TestPasswordRecoveryForAnUnknownEmailSucceedsWithoutSendingAnything(t *testing.T) {
	fixture := newFixtureWithEmail(t, emailOn)

	err := fixture.service.RequestPasswordRecovery(t.Context(), "bob@example.com", "")

	require.NoError(t, err)
	assert.Empty(t, fixture.mailer.messages())
}

func TestARecoveryLinkExpiresAfterOneHour(t *testing.T) {
	fixture := newFixtureWithEmail(t, emailOn)
	_, err := fixture.service.CreateUser(t.Context(), aliceEmail, alicePassword)
	require.NoError(t, err)
	require.NoError(t, fixture.service.RequestPasswordRecovery(t.Context(), aliceEmail, ""))
	_, token := linkToken(t, fixture.mailer.messages()[0])
	fixture.clock.Advance(time.Hour)

	_, err = fixture.service.Verify(t.Context(), account.PurposePasswordRecovery, token)

	require.ErrorIs(t, err, account.ErrInvalidLink)
}

func TestARecoveryLinkConfirmsTheEmail(t *testing.T) {
	fixture := newFixtureWithEmail(t, emailConfirmationRequired)
	_, err := fixture.service.SignUp(t.Context(), aliceEmail, alicePassword, nil, "")
	require.NoError(t, err)
	fixture.clock.Advance(2 * time.Minute)
	require.NoError(t, fixture.service.RequestPasswordRecovery(t.Context(), aliceEmail, ""))
	_, token := linkToken(t, fixture.mailer.messages()[1])

	verified, err := fixture.service.Verify(t.Context(), account.PurposePasswordRecovery, token)

	require.NoError(t, err)
	assert.False(t, verified.User.EmailConfirmedAt.IsZero())
}

func TestEmailFeaturesAreRefusedWhenEmailIsOff(t *testing.T) {
	tests := []struct {
		name string
		send func(fixture fixture, t *testing.T) error
	}{
		{name: "resend confirmation", send: func(fixture fixture, t *testing.T) error {
			return fixture.service.ResendConfirmation(t.Context(), aliceEmail, "")
		}},
		{name: "password recovery", send: func(fixture fixture, t *testing.T) error {
			return fixture.service.RequestPasswordRecovery(t.Context(), aliceEmail, "")
		}},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			fixture := newFixture(t)

			err := test.send(fixture, t)

			require.ErrorIs(t, err, account.ErrEmailDisabled)
		})
	}
}

func TestChangingThePasswordLetsTheUserSignInWithTheNewOne(t *testing.T) {
	fixture := newFixture(t)
	signedUp, err := fixture.signUp(t, aliceEmail, alicePassword)
	require.NoError(t, err)
	claims, err := fixture.accessTokens.Verify(signedUp.AccessToken)
	require.NoError(t, err)

	_, err = fixture.service.ChangePassword(t.Context(), claims.Subject, claims.SessionID, newPassword)

	require.NoError(t, err)
	_, err = fixture.service.SignInWithPassword(t.Context(), aliceEmail, newPassword)
	require.NoError(t, err)
	_, err = fixture.service.SignInWithPassword(t.Context(), aliceEmail, alicePassword)
	require.ErrorIs(t, err, account.ErrInvalidCredentials)
}

func TestChangingThePasswordEndsTheOtherSessionsOnly(t *testing.T) {
	fixture := newFixture(t)
	current, err := fixture.signUp(t, aliceEmail, alicePassword)
	require.NoError(t, err)
	other, err := fixture.service.SignInWithPassword(t.Context(), aliceEmail, alicePassword)
	require.NoError(t, err)
	currentClaims, err := fixture.accessTokens.Verify(current.AccessToken)
	require.NoError(t, err)
	otherClaims, err := fixture.accessTokens.Verify(other.AccessToken)
	require.NoError(t, err)

	_, err = fixture.service.ChangePassword(t.Context(), currentClaims.Subject, currentClaims.SessionID, newPassword)

	require.NoError(t, err)
	assert.False(t, fixture.store.sessionRevoked(currentClaims.SessionID))
	assert.True(t, fixture.store.sessionRevoked(otherClaims.SessionID))
}

func TestChangingThePasswordRejectsAWeakOne(t *testing.T) {
	fixture := newFixture(t)
	signedUp, err := fixture.signUp(t, aliceEmail, alicePassword)
	require.NoError(t, err)
	claims, err := fixture.accessTokens.Verify(signedUp.AccessToken)
	require.NoError(t, err)

	_, err = fixture.service.ChangePassword(t.Context(), claims.Subject, claims.SessionID, "short")

	require.ErrorIs(t, err, account.ErrWeakPassword)
}

func TestANewPasswordMayNotContainTheUsersEmail(t *testing.T) {
	fixture := newFixture(t)
	signedUp, err := fixture.signUp(t, aliceEmail, alicePassword)
	require.NoError(t, err)
	claims, err := fixture.accessTokens.Verify(signedUp.AccessToken)
	require.NoError(t, err)

	_, err = fixture.service.ChangePassword(t.Context(), claims.Subject, claims.SessionID, "my password is "+aliceEmail)

	var reasonError *account.ReasonError
	require.ErrorAs(t, err, &reasonError)
	assert.Equal(t, account.ReasonPasswordContainsEmail, reasonError.Reason)
}

func TestUsersCreatedByAnAdministratorCountAsConfirmed(t *testing.T) {
	fixture := newFixtureWithEmail(t, emailConfirmationRequired)

	user, err := fixture.service.CreateUser(t.Context(), aliceEmail, alicePassword)

	require.NoError(t, err)
	assert.False(t, user.EmailConfirmedAt.IsZero())
	_, err = fixture.service.SignInWithPassword(t.Context(), aliceEmail, alicePassword)
	require.NoError(t, err)
}
