package account_test

import (
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/baseveo/baseveo-auth/internal/account"
)

// failMagicLinkCodes sends count wrong codes for Bob's sign-in emails, asking for a new email
// every five failures since a code stops working after five. Each new email moves the clock one
// minute forward, past the email throttle.
func failMagicLinkCodes(t *testing.T, fixture fixture, count int) {
	t.Helper()
	var code string
	for failed := range count {
		if failed%5 == 0 {
			fixture.clock.Advance(time.Minute)
			_, code = requestMagicLink(t, fixture)
		}
		_, err := fixture.service.VerifyCode(t.Context(), account.PurposeMagicLink, bobEmail, otherCode(code))
		require.ErrorIs(t, err, account.ErrInvalidLink)
	}
}

// failRecoveryCodes sends count wrong codes for Bob's password recovery emails, like
// failMagicLinkCodes.
func failRecoveryCodes(t *testing.T, fixture fixture, count int) {
	t.Helper()
	for failed := range count {
		if failed%5 == 0 {
			fixture.clock.Advance(time.Minute)
			require.NoError(t, fixture.service.RequestPasswordRecovery(t.Context(), bobEmail, ""))
		}
		code := emailCode(t, fixture.mailer.messages()[len(fixture.mailer.messages())-1])
		_, err := fixture.service.VerifyCode(t.Context(), account.PurposePasswordRecovery, bobEmail, otherCode(code))
		require.ErrorIs(t, err, account.ErrInvalidLink)
	}
}

// newEmailAfterOneMinute asks a new sign-in email for Bob once the throttle allows it.
func newEmailAfterOneMinute(t *testing.T, fixture fixture) (string, string) {
	t.Helper()
	fixture.clock.Advance(time.Minute)
	return requestMagicLink(t, fixture)
}

func TestAnAccountStillAcceptsACorrectCodeAfterNineteenFailures(t *testing.T) {
	fixture := newFixtureWithEmail(t, emailOn)
	failMagicLinkCodes(t, fixture, 19)
	_, code := newEmailAfterOneMinute(t, fixture)

	signedIn, err := fixture.service.VerifyCode(t.Context(), account.PurposeMagicLink, bobEmail, code)

	require.NoError(t, err)
	assert.Equal(t, bobEmail, signedIn.User.Email)
}

func TestAnAccountRefusesEvenACorrectCodeAfterTwentyFailures(t *testing.T) {
	fixture := newFixtureWithEmail(t, emailOn)
	failMagicLinkCodes(t, fixture, 20)
	_, code := newEmailAfterOneMinute(t, fixture)

	_, err := fixture.service.VerifyCode(t.Context(), account.PurposeMagicLink, bobEmail, code)

	require.ErrorIs(t, err, account.ErrTooManyCodeAttempts)
}

func TestTheCodeLimitSaysWhenTheOldestFailureLeavesTheWindow(t *testing.T) {
	fixture := newFixtureWithEmail(t, emailOn)
	// The first failure happens one minute in, the code below is tried five minutes in.
	failMagicLinkCodes(t, fixture, 20)
	_, code := newEmailAfterOneMinute(t, fixture)

	_, err := fixture.service.VerifyCode(t.Context(), account.PurposeMagicLink, bobEmail, code)

	var limitError *account.TooManyCodeAttemptsError
	require.ErrorAs(t, err, &limitError)
	assert.Equal(t, 24*time.Hour-4*time.Minute, limitError.RetryAfter)
}

func TestFailedCodesOfEveryPurposeCountTogether(t *testing.T) {
	fixture := newFixtureWithEmail(t, emailOn)
	failMagicLinkCodes(t, fixture, 10)
	failRecoveryCodes(t, fixture, 10)
	_, code := newEmailAfterOneMinute(t, fixture)

	_, err := fixture.service.VerifyCode(t.Context(), account.PurposeMagicLink, bobEmail, code)

	require.ErrorIs(t, err, account.ErrTooManyCodeAttempts)
}

func TestASuccessfulCodeDoesNotResetTheFailedCodeCount(t *testing.T) {
	fixture := newFixtureWithEmail(t, emailOn)
	failMagicLinkCodes(t, fixture, 10)
	_, code := newEmailAfterOneMinute(t, fixture)
	_, err := fixture.service.VerifyCode(t.Context(), account.PurposeMagicLink, bobEmail, code)
	require.NoError(t, err)
	failMagicLinkCodes(t, fixture, 10)
	_, code = newEmailAfterOneMinute(t, fixture)

	_, err = fixture.service.VerifyCode(t.Context(), account.PurposeMagicLink, bobEmail, code)

	require.ErrorIs(t, err, account.ErrTooManyCodeAttempts)
}

func TestCodesWorkAgainOnceTheOldestFailureIsADayOld(t *testing.T) {
	fixture := newFixtureWithEmail(t, emailOn)
	// The failures happen one to four minutes in: the five of the first minute leave the window
	// at 24 hours and one minute.
	failMagicLinkCodes(t, fixture, 20)
	fixture.clock.Advance(24*time.Hour - 3*time.Minute)
	_, code := requestMagicLink(t, fixture)

	_, err := fixture.service.VerifyCode(t.Context(), account.PurposeMagicLink, bobEmail, code)

	require.NoError(t, err)
}

func TestCodesRefusedByTheLimitDoNotExtendIt(t *testing.T) {
	fixture := newFixtureWithEmail(t, emailOn)
	// The failures happen one to four minutes in, the refused codes five minutes in. If the refused
	// codes counted, they would replace the five failures of the first minute when those leave the
	// window, and the account would still be over the limit.
	failMagicLinkCodes(t, fixture, 20)
	_, code := newEmailAfterOneMinute(t, fixture)
	for range 5 {
		_, err := fixture.service.VerifyCode(t.Context(), account.PurposeMagicLink, bobEmail, otherCode(code))
		require.ErrorIs(t, err, account.ErrTooManyCodeAttempts)
	}
	fixture.clock.Advance(24*time.Hour - 4*time.Minute)
	_, code = requestMagicLink(t, fixture)

	_, err := fixture.service.VerifyCode(t.Context(), account.PurposeMagicLink, bobEmail, code)

	require.NoError(t, err)
}

func TestLinksKeepWorkingWhileCodesAreLimited(t *testing.T) {
	fixture := newFixtureWithEmail(t, emailOn)
	failMagicLinkCodes(t, fixture, 20)
	token, _ := newEmailAfterOneMinute(t, fixture)

	signedIn, err := fixture.service.Verify(t.Context(), account.PurposeMagicLink, token)

	require.NoError(t, err)
	assert.Equal(t, bobEmail, signedIn.User.Email)
}

func TestVerifyEndpointAnswers429WhenTheAccountHasTooManyFailedCodes(t *testing.T) {
	client := newAPIClientWithEmail(t, emailOn)
	failMagicLinkCodes(t, client.fixture, 20)
	_, code := newEmailAfterOneMinute(t, client.fixture)

	recorder := client.send(http.MethodPost, "/verify", `{"type":"magiclink","email":"`+bobEmail+`","code":"`+code+`"}`, "")

	assert.Equal(t, http.StatusTooManyRequests, recorder.Code)
	assert.Equal(t, "86160", recorder.Header().Get("Retry-After"))
	assert.Equal(t, detailedError{
		Error: "rate_limited", Reason: "too_many_code_attempts", Parameter: "code",
		Message: "too many wrong codes for this account: open the link from the email instead, or try again later",
	}, decodeDetailedError(t, recorder))
}
