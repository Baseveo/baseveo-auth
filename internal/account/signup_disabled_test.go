package account_test

import (
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/baseveo/baseveo-auth/internal/account"
)

func disableSignUp(dependencies *account.Dependencies) {
	dependencies.SignUpDisabled = true
}

func TestSignUpIsRefusedWhenSignUpIsDisabled(t *testing.T) {
	fixture := newFixtureWith(t, emailOff, disableSignUp)

	_, err := fixture.signUp(t, bobEmail, alicePassword)

	require.ErrorIs(t, err, account.ErrSignUpDisabled)
}

func TestTheSignUpEndpointAnswers403WhenSignUpIsDisabled(t *testing.T) {
	client := newAPIClientFromFixture(t, newFixtureWith(t, emailOff, disableSignUp))

	recorder := client.send(http.MethodPost, "/signup", `{"email":"bob@example.com","password":"`+alicePassword+`"}`, "")

	assert.Equal(t, http.StatusForbidden, recorder.Code)
	assert.Equal(t, "signup_disabled", decodeDetailedError(t, recorder).Error)
}

func TestAnEmailCodeForAnUnknownAddressCreatesNoAccountWhenSignUpIsDisabled(t *testing.T) {
	fixture := newFixtureWith(t, emailOn, disableSignUp)

	err := fixture.service.RequestMagicLink(t.Context(), bobEmail, true, nil, "")

	require.NoError(t, err)
	assert.Empty(t, fixture.mailer.messages())
	_, findErr := fixture.store.FindUserByEmail(t.Context(), bobEmail)
	require.ErrorIs(t, findErr, account.ErrUserNotFound)
}

func TestAnEmailCodeStillReachesAnExistingAccountWhenSignUpIsDisabled(t *testing.T) {
	fixture := newFixtureWith(t, emailOn, disableSignUp)
	_, err := fixture.service.CreateUser(t.Context(), bobEmail, alicePassword)
	require.NoError(t, err)

	err = fixture.service.RequestMagicLink(t.Context(), bobEmail, true, nil, "")

	require.NoError(t, err)
	assert.Len(t, fixture.mailer.messages(), 1)
}

func TestOAuthSignInOfAnUnknownAddressGoesBackWithSignUpDisabled(t *testing.T) {
	fixture, _ := newFixtureWithOAuth(t, disableSignUp)

	_, err := fixture.service.FinishOAuth(t.Context(), account.OAuthCallback{State: startOAuth(t, fixture), Code: "provider-code"})

	var oauthError *account.OAuthError
	require.ErrorAs(t, err, &oauthError)
	assert.Equal(t, account.OAuthSignUpDisabled, oauthError.Code)
	_, findErr := fixture.store.FindUserByEmail(t.Context(), bobEmail)
	require.ErrorIs(t, findErr, account.ErrUserNotFound)
}

func TestOAuthSignInStillReachesAnExistingAccountWhenSignUpIsDisabled(t *testing.T) {
	fixture, _ := newFixtureWithOAuth(t, disableSignUp)
	existing, err := fixture.service.CreateUser(t.Context(), bobEmail, alicePassword)
	require.NoError(t, err)

	signedIn, err := fixture.service.ExchangeAuthCode(t.Context(), finishOAuth(t, fixture), testCodeVerifier)

	require.NoError(t, err)
	assert.Equal(t, existing.ID, signedIn.User.ID)
}

func TestAnInvitationStillCreatesAUserWhenSignUpIsDisabled(t *testing.T) {
	fixture := newFixtureWith(t, emailOn, disableSignUp)

	invited, err := fixture.service.Invite(t.Context(), bobEmail, nil, "")

	require.NoError(t, err)
	assert.Equal(t, bobEmail, invited.Email)
}

func TestTheSettingsTellThatSignUpIsDisabled(t *testing.T) {
	fixture := newFixtureWith(t, emailOff, disableSignUp)

	settings := fixture.service.Settings()

	assert.False(t, settings.SignUpEnabled)
}
