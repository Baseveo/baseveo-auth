package account_test

import (
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/baseveo/baseveo-auth/internal/account"
)

const bobEmail = "bob@example.com"

// requestMagicLink asks a sign-in email for Bob and returns its link token and code.
func requestMagicLink(t *testing.T, fixture fixture) (string, string) {
	t.Helper()
	require.NoError(t, fixture.service.RequestMagicLink(t.Context(), bobEmail, true, nil, ""))
	messages := fixture.mailer.messages()
	require.NotEmpty(t, messages)
	latest := messages[len(messages)-1]
	_, token := linkToken(t, latest)
	return token, emailCode(t, latest)
}

// otherCode returns a six-digit code that differs from code.
func otherCode(code string) string {
	if code == "000000" {
		return "111111"
	}
	return "000000"
}

func TestMagicLinkRequestEmailsALinkAndASixDigitCode(t *testing.T) {
	fixture := newFixtureWithEmail(t, emailOn)

	err := fixture.service.RequestMagicLink(t.Context(), bobEmail, true, nil, "")

	require.NoError(t, err)
	messages := fixture.mailer.messages()
	require.Len(t, messages, 1)
	assert.Equal(t, "Your sign-in link", messages[0].Subject)
	linkType, _ := linkToken(t, messages[0])
	assert.Equal(t, "magiclink", linkType)
	assert.Regexp(t, `^[0-9]{6}$`, emailCode(t, messages[0]))
}

func TestMagicLinkRequestWithoutAccountCreationSendsNothingToAnUnknownAddress(t *testing.T) {
	fixture := newFixtureWithEmail(t, emailOn)

	err := fixture.service.RequestMagicLink(t.Context(), bobEmail, false, nil, "")

	require.NoError(t, err)
	assert.Empty(t, fixture.mailer.messages())
}

func TestMagicLinkSignsANewUserInAndConfirmsTheirEmail(t *testing.T) {
	fixture := newFixtureWithEmail(t, emailConfirmationRequired)
	token, _ := requestMagicLink(t, fixture)

	signedIn, err := fixture.service.Verify(t.Context(), account.PurposeMagicLink, token)

	require.NoError(t, err)
	assert.Equal(t, bobEmail, signedIn.User.Email)
	assert.False(t, signedIn.User.EmailConfirmedAt.IsZero())
}

func TestEmailCodeSignsTheUserIn(t *testing.T) {
	fixture := newFixtureWithEmail(t, emailOn)
	_, code := requestMagicLink(t, fixture)

	signedIn, err := fixture.service.VerifyCode(t.Context(), account.PurposeMagicLink, "Bob@Example.com", code)

	require.NoError(t, err)
	assert.Equal(t, bobEmail, signedIn.User.Email)
}

func TestEmailCodeConfirmsASignUp(t *testing.T) {
	fixture := newFixtureWithEmail(t, emailConfirmationRequired)
	_, err := fixture.service.SignUp(t.Context(), aliceEmail, alicePassword, nil, "")
	require.NoError(t, err)
	code := emailCode(t, fixture.mailer.messages()[0])

	_, err = fixture.service.VerifyCode(t.Context(), account.PurposeEmailConfirmation, aliceEmail, code)

	require.NoError(t, err)
	_, err = fixture.service.SignInWithPassword(t.Context(), aliceEmail, alicePassword)
	require.NoError(t, err)
}

func TestUsingTheCodeMakesTheLinkOfTheSameEmailUnusable(t *testing.T) {
	fixture := newFixtureWithEmail(t, emailOn)
	token, code := requestMagicLink(t, fixture)
	_, err := fixture.service.VerifyCode(t.Context(), account.PurposeMagicLink, bobEmail, code)
	require.NoError(t, err)

	_, err = fixture.service.Verify(t.Context(), account.PurposeMagicLink, token)

	require.ErrorIs(t, err, account.ErrInvalidLink)
}

func TestACodeStopsWorkingAfterFiveWrongAttempts(t *testing.T) {
	fixture := newFixtureWithEmail(t, emailOn)
	_, code := requestMagicLink(t, fixture)
	wrongCode := otherCode(code)
	for range 5 {
		_, err := fixture.service.VerifyCode(t.Context(), account.PurposeMagicLink, bobEmail, wrongCode)
		require.ErrorIs(t, err, account.ErrInvalidLink)
	}

	_, err := fixture.service.VerifyCode(t.Context(), account.PurposeMagicLink, bobEmail, code)

	require.ErrorIs(t, err, account.ErrInvalidLink)
}

func TestACodeExpiresWithItsLink(t *testing.T) {
	fixture := newFixtureWithEmail(t, emailOn)
	_, code := requestMagicLink(t, fixture)
	fixture.clock.Advance(time.Hour)

	_, err := fixture.service.VerifyCode(t.Context(), account.PurposeMagicLink, bobEmail, code)

	require.ErrorIs(t, err, account.ErrInvalidLink)
}

func TestACodeForAnUnknownAddressFailsLikeAWrongCode(t *testing.T) {
	fixture := newFixtureWithEmail(t, emailOn)

	_, err := fixture.service.VerifyCode(t.Context(), account.PurposeMagicLink, "nobody@example.com", "123456")

	require.ErrorIs(t, err, account.ErrInvalidLink)
}

func TestPasswordSignInFailsForAnAccountWithoutAPassword(t *testing.T) {
	fixture := newFixtureWithEmail(t, emailOn)
	requestMagicLink(t, fixture)

	_, err := fixture.service.SignInWithPassword(t.Context(), bobEmail, "")

	require.ErrorIs(t, err, account.ErrInvalidCredentials)
}

func TestAPasswordlessUserCanChooseAPassword(t *testing.T) {
	fixture := newFixtureWithEmail(t, emailOn)
	token, _ := requestMagicLink(t, fixture)
	signedIn, err := fixture.service.Verify(t.Context(), account.PurposeMagicLink, token)
	require.NoError(t, err)
	claims, err := fixture.accessTokens.Verify(signedIn.AccessToken)
	require.NoError(t, err)

	_, err = fixture.service.ChangePassword(t.Context(), claims.Subject, claims.SessionID, newPassword)

	require.NoError(t, err)
	_, err = fixture.service.SignInWithPassword(t.Context(), bobEmail, newPassword)
	require.NoError(t, err)
}

func TestMagicLinkLocksOutWhoeverRegisteredTheAddressFirst(t *testing.T) {
	fixture := newFixtureWithEmail(t, emailOn)
	attacker, err := fixture.signUp(t, bobEmail, "the attacker's password")
	require.NoError(t, err)
	attackerClaims, err := fixture.accessTokens.Verify(attacker.AccessToken)
	require.NoError(t, err)
	fixture.clock.Advance(2 * time.Minute)
	token, _ := requestMagicLink(t, fixture)

	_, err = fixture.service.Verify(t.Context(), account.PurposeMagicLink, token)

	require.NoError(t, err)
	assert.True(t, fixture.store.sessionRevoked(attackerClaims.SessionID))
	_, err = fixture.service.SignInWithPassword(t.Context(), bobEmail, "the attacker's password")
	require.ErrorIs(t, err, account.ErrInvalidCredentials)
}

func TestMagicLinkKeepsThePasswordOfAConfirmedAccount(t *testing.T) {
	fixture := newFixtureWithEmail(t, emailOn)
	_, err := fixture.service.CreateUser(t.Context(), bobEmail, alicePassword)
	require.NoError(t, err)
	token, _ := requestMagicLink(t, fixture)

	_, err = fixture.service.Verify(t.Context(), account.PurposeMagicLink, token)

	require.NoError(t, err)
	_, err = fixture.service.SignInWithPassword(t.Context(), bobEmail, alicePassword)
	require.NoError(t, err)
}

func TestMagicLinkRequestIsRefusedWhenEmailIsOff(t *testing.T) {
	fixture := newFixture(t)

	err := fixture.service.RequestMagicLink(t.Context(), bobEmail, true, nil, "")

	require.ErrorIs(t, err, account.ErrEmailDisabled)
}

func TestOTPEndpointAnswers202AndHonoursCreateUser(t *testing.T) {
	client := newAPIClientWithEmail(t, emailOn)

	recorder := client.send(http.MethodPost, "/otp", `{"email":"bob@example.com","create_user":false}`, "")

	assert.Equal(t, http.StatusAccepted, recorder.Code)
	assert.Empty(t, client.fixture.mailer.messages())
}

func TestVerifyEndpointAcceptsAnEmailAndACode(t *testing.T) {
	client := newAPIClientWithEmail(t, emailOn)
	client.send(http.MethodPost, "/otp", `{"email":"bob@example.com"}`, "")
	code := emailCode(t, client.fixture.mailer.messages()[0])

	recorder := client.send(http.MethodPost, "/verify", `{"type":"magiclink","email":"bob@example.com","code":"`+code+`"}`, "")

	require.Equal(t, http.StatusOK, recorder.Code, recorder.Body.String())
	assert.Equal(t, bobEmail, decode[sessionBody](t, recorder).User.Email)
}

func TestVerifyEndpointRefusesATokenAndACodeTogether(t *testing.T) {
	client := newAPIClientWithEmail(t, emailOn)

	recorder := client.send(http.MethodPost, "/verify", `{"type":"magiclink","token":"abc","email":"bob@example.com","code":"123456"}`, "")

	assert.Equal(t, http.StatusBadRequest, recorder.Code)
	assert.Equal(t, "invalid_request", decode[errorBody](t, recorder).Error)
}
