package account_test

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func (client apiClient) signInWithPassword(email, password string) *httptest.ResponseRecorder {
	client.t.Helper()
	return client.send(http.MethodPost, "/token?grant_type=password", `{"email":"`+email+`","password":"`+password+`"}`, "")
}

// wrongPasswords sends count wrong passwords for email, each refused as invalid credentials.
func (client apiClient) wrongPasswords(email string, count int) {
	client.t.Helper()
	for range count {
		recorder := client.signInWithPassword(email, "not the password")
		require.Equal(client.t, http.StatusBadRequest, recorder.Code, recorder.Body.String())
	}
}

func assertTooManySignInAttempts(t *testing.T, recorder *httptest.ResponseRecorder, retryAfter string) {
	t.Helper()
	assert.Equal(t, http.StatusTooManyRequests, recorder.Code, recorder.Body.String())
	assert.Equal(t, retryAfter, recorder.Header().Get("Retry-After"))
	assert.Equal(t, detailedError{
		Error: "rate_limited", Reason: "too_many_sign_in_attempts",
		Message: "too many failed sign-ins for this address: try again later, or sign in another way",
	}, decodeDetailedError(t, recorder))
}

func TestTheRightPasswordIsRefusedAfterTenWrongOnes(t *testing.T) {
	client := newAPIClient(t)
	client.signUp()
	client.wrongPasswords("alice@example.com", 10)

	recorder := client.signInWithPassword("alice@example.com", alicePassword)

	assertTooManySignInAttempts(t, recorder, "900")
}

func TestAnUnknownAddressIsThrottledLikeAnAccount(t *testing.T) {
	client := newAPIClient(t)
	client.wrongPasswords("nobody@example.com", 10)

	recorder := client.signInWithPassword("nobody@example.com", alicePassword)

	assertTooManySignInAttempts(t, recorder, "900")
}

func TestWrongPasswordsCountForTheAddressWhateverItsCase(t *testing.T) {
	client := newAPIClient(t)
	client.signUp()
	client.wrongPasswords("Alice@Example.COM", 10)

	recorder := client.signInWithPassword("alice@example.com", alicePassword)

	assertTooManySignInAttempts(t, recorder, "900")
}

func TestWrongPasswordsForOneAddressLeaveTheOthersAlone(t *testing.T) {
	client := newAPIClient(t)
	client.signUp()
	client.wrongPasswords("bob@example.com", 10)

	recorder := client.signInWithPassword("alice@example.com", alicePassword)

	assert.Equal(t, http.StatusOK, recorder.Code, recorder.Body.String())
}

func TestThePasswordWorksAgainOnceTheWrongOnesLeaveTheWindow(t *testing.T) {
	client := newAPIClient(t)
	client.signUp()
	client.wrongPasswords("alice@example.com", 10)
	client.clock.Advance(15 * time.Minute)

	recorder := client.signInWithPassword("alice@example.com", alicePassword)

	assert.Equal(t, http.StatusOK, recorder.Code, recorder.Body.String())
}

func TestTheRightPasswordClearsTheWrongOnesBeforeIt(t *testing.T) {
	client := newAPIClient(t)
	client.signUp()
	client.wrongPasswords("alice@example.com", 9)
	accepted := client.signInWithPassword("alice@example.com", alicePassword)
	require.Equal(t, http.StatusOK, accepted.Code, accepted.Body.String())
	client.wrongPasswords("alice@example.com", 9)

	recorder := client.signInWithPassword("alice@example.com", alicePassword)

	assert.Equal(t, http.StatusOK, recorder.Code, recorder.Body.String())
}
