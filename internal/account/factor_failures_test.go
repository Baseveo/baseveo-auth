package account_test

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// wrongFactorCodes sends count wrong TOTP codes for the factor in the session, opening a new
// challenge whenever the current one has taken its five.
func (client mfaClient) wrongFactorCodes(accessToken, factorID string, count int) {
	client.t.Helper()
	var challengeID string
	for attempt := range count {
		if attempt%5 == 0 {
			challengeID = client.challenge(accessToken, factorID).ID
		}
		recorder := client.verify(accessToken, factorID, challengeID, "000000")
		require.Equal(client.t, http.StatusBadRequest, recorder.Code, recorder.Body.String())
	}
}

// wrongRecoveryCodes sends count well-formed recovery codes that the user does not have.
func (client mfaClient) wrongRecoveryCodes(accessToken string, count int) {
	client.t.Helper()
	for range count {
		recorder := client.verifyRecoveryCode(accessToken, "00000-00000")
		require.Equal(client.t, http.StatusBadRequest, recorder.Code, recorder.Body.String())
	}
}

func assertTooManyFactorAttempts(t *testing.T, recorder *httptest.ResponseRecorder, retryAfter string) {
	t.Helper()
	assert.Equal(t, http.StatusTooManyRequests, recorder.Code, recorder.Body.String())
	assert.Equal(t, retryAfter, recorder.Header().Get("Retry-After"))
	assert.Equal(t, detailedError{
		Error: "rate_limited", Reason: "too_many_factor_attempts", Parameter: "code",
		Message: "too many wrong second factor codes for this account: try again later",
	}, decodeDetailedError(t, recorder))
}

func TestARightFactorCodeIsRefusedAfterTenWrongOnesAcrossChallenges(t *testing.T) {
	client := newMFAClient(t, emailOff)
	enrolment, _ := client.verifiedSession()
	session := client.passwordSession()
	client.wrongFactorCodes(session.AccessToken, enrolment.ID, 10)
	challenge := client.challenge(session.AccessToken, enrolment.ID)

	recorder := client.verify(session.AccessToken, enrolment.ID, challenge.ID, client.codeAt(enrolment, 0))

	assertTooManyFactorAttempts(t, recorder, "900")
}

func TestARightRecoveryCodeIsRefusedAfterTenWrongOnes(t *testing.T) {
	client := newMFAClient(t, emailOff)
	_, verified := client.verifiedSession()
	codes := client.generateRecoveryCodes(verified.AccessToken)
	session := client.passwordSession()
	client.wrongRecoveryCodes(session.AccessToken, 10)

	recorder := client.verifyRecoveryCode(session.AccessToken, codes[0])

	assertTooManyFactorAttempts(t, recorder, "900")
}

func TestWrongFactorAndRecoveryCodesShareOneLimit(t *testing.T) {
	client := newMFAClient(t, emailOff)
	enrolment, verified := client.verifiedSession()
	codes := client.generateRecoveryCodes(verified.AccessToken)
	session := client.passwordSession()
	client.wrongFactorCodes(session.AccessToken, enrolment.ID, 5)
	client.wrongRecoveryCodes(session.AccessToken, 5)

	recorder := client.verifyRecoveryCode(session.AccessToken, codes[0])

	assertTooManyFactorAttempts(t, recorder, "900")
}

func TestTheRetryAfterCountsFromTheOldestWrongCode(t *testing.T) {
	client := newMFAClient(t, emailOff)
	_, verified := client.verifiedSession()
	codes := client.generateRecoveryCodes(verified.AccessToken)
	session := client.passwordSession()
	client.wrongRecoveryCodes(session.AccessToken, 1)
	client.clock.Advance(5 * time.Minute)
	client.wrongRecoveryCodes(session.AccessToken, 9)

	recorder := client.verifyRecoveryCode(session.AccessToken, codes[0])

	assertTooManyFactorAttempts(t, recorder, "600")
}

func TestARightCodeWorksAgainOnceTheWrongOnesLeaveTheWindow(t *testing.T) {
	client := newMFAClient(t, emailOff)
	enrolment, _ := client.verifiedSession()
	session := client.passwordSession()
	client.wrongFactorCodes(session.AccessToken, enrolment.ID, 10)
	client.clock.Advance(15 * time.Minute)
	later := client.passwordSession()
	challenge := client.challenge(later.AccessToken, enrolment.ID)

	recorder := client.verify(later.AccessToken, enrolment.ID, challenge.ID, client.codeAt(enrolment, 0))

	assert.Equal(t, http.StatusOK, recorder.Code, recorder.Body.String())
}

func TestARightCodeClearsTheWrongOnesBeforeIt(t *testing.T) {
	client := newMFAClient(t, emailOff)
	_, verified := client.verifiedSession()
	codes := client.generateRecoveryCodes(verified.AccessToken)
	session := client.passwordSession()
	client.wrongRecoveryCodes(session.AccessToken, 9)
	accepted := client.verifyRecoveryCode(session.AccessToken, codes[0])
	require.Equal(t, http.StatusOK, accepted.Code, accepted.Body.String())
	again := client.passwordSession()
	client.wrongRecoveryCodes(again.AccessToken, 9)

	recorder := client.verifyRecoveryCode(again.AccessToken, codes[1])

	assert.Equal(t, http.StatusOK, recorder.Code, recorder.Body.String())
}

func TestRefusedCodesDoNotExtendTheLimit(t *testing.T) {
	client := newMFAClient(t, emailOff)
	_, verified := client.verifiedSession()
	codes := client.generateRecoveryCodes(verified.AccessToken)
	session := client.passwordSession()
	client.wrongRecoveryCodes(session.AccessToken, 10)
	client.clock.Advance(10 * time.Minute)
	refused := client.verifyRecoveryCode(session.AccessToken, "00000-00000")
	require.Equal(t, http.StatusTooManyRequests, refused.Code, refused.Body.String())
	client.clock.Advance(5 * time.Minute)

	recorder := client.verifyRecoveryCode(client.passwordSession().AccessToken, codes[0])

	assert.Equal(t, http.StatusOK, recorder.Code, recorder.Body.String())
}
