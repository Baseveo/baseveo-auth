package account_test

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/baseveo/baseveo-auth/internal/account"
	"github.com/baseveo/baseveo-auth/internal/mail"
)

const currentPasswordJSON = `"current_password":"correct horse battery staple"`

func (client apiClient) reauthenticate(accessToken string) *httptest.ResponseRecorder {
	client.t.Helper()
	return client.send(http.MethodPost, "/reauthenticate", "", accessToken)
}

// reauthenticationCode asks for a reauthentication code and reads it from the email sent.
func (client apiClient) reauthenticationCode(accessToken string) string {
	client.t.Helper()
	recorder := client.reauthenticate(accessToken)
	require.Equal(client.t, http.StatusAccepted, recorder.Code, recorder.Body.String())
	sent := client.fixture.mailer.messages()
	return reauthenticationCodeIn(client.t, sent[len(sent)-1])
}

// recoverySession signs Alice up, then opens a session with the password recovery link she
// asks for.
func (client apiClient) recoverySession() sessionBody {
	client.t.Helper()
	client.signUp()
	client.clock.Advance(2 * time.Minute)
	recoveryRequest := client.send(http.MethodPost, "/recover", `{"email":"alice@example.com"}`, "")
	require.Equal(client.t, http.StatusAccepted, recoveryRequest.Code, recoveryRequest.Body.String())
	sent := client.fixture.mailer.messages()
	linkType, token := linkToken(client.t, sent[len(sent)-1])
	recorder := client.send(http.MethodPost, "/verify", `{"type":"`+linkType+`","token":"`+token+`"}`, "")
	require.Equal(client.t, http.StatusOK, recorder.Code, recorder.Body.String())
	return decode[sessionBody](client.t, recorder)
}

// changePassword asks for a new password, with extra fields such as a proof.
func (client apiClient) changePassword(accessToken, extra string) *httptest.ResponseRecorder {
	client.t.Helper()
	body := `{"password":"` + newPassword + `"`
	if extra != "" {
		body += "," + extra
	}
	return client.send(http.MethodPut, "/user", body+"}", accessToken)
}

func TestAPasswordOrEmailChangeWithoutAProofIsRefusedEvenRightAfterSignIn(t *testing.T) {
	tests := []struct {
		name string
		body string
	}{
		{name: "password", body: `{"password":"` + newPassword + `"}`},
		{name: "email", body: `{"email":"alice@new.example.com"}`},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			client := newAPIClientWithEmail(t, emailOn)
			session := client.signUp()

			recorder := client.send(http.MethodPut, "/user", test.body, session.AccessToken)

			assert.Equal(t, http.StatusUnauthorized, recorder.Code)
			assert.Equal(t, detailedError{
				Error: "reauthentication_needed", Expected: []string{"current_password", "nonce"},
				Message: "this change needs a fresh proof: send current_password, or the code of POST /reauthenticate as nonce, " +
					"or verify a second factor in this session first",
			}, decodeDetailedError(t, recorder))
		})
	}
}

func TestAMetadataChangeNeedsNoProof(t *testing.T) {
	client := newAPIClientWithEmail(t, emailOn)
	session := client.signUp()

	recorder := client.send(http.MethodPut, "/user", `{"data":{"theme":"dark"}}`, session.AccessToken)

	assert.Equal(t, http.StatusOK, recorder.Code, recorder.Body.String())
}

func TestEachFreshProofAllowsAPasswordChange(t *testing.T) {
	tests := []struct {
		name string
		// proof returns the access token of the session to change the password from, and the
		// fields of the proof to send with the change.
		proof func(client mfaClient) (string, string)
	}{
		{name: "current password", proof: func(client mfaClient) (string, string) {
			return client.signUp().AccessToken, currentPasswordJSON
		}},
		{name: "emailed code", proof: func(client mfaClient) (string, string) {
			session := client.signUp()
			return session.AccessToken, `"nonce":"` + client.reauthenticationCode(session.AccessToken) + `"`
		}},
		{name: "second factor verified in this session", proof: func(client mfaClient) (string, string) {
			_, session := client.verifiedSession()
			return session.AccessToken, ""
		}},
		{name: "recovery link that opened this session", proof: func(client mfaClient) (string, string) {
			return client.recoverySession().AccessToken, ""
		}},
		{name: "invitation link that opened this session", proof: func(client mfaClient) (string, string) {
			_, err := client.fixture.service.Invite(client.t.Context(), aliceEmail, nil, "")
			require.NoError(client.t, err)
			_, token := linkToken(client.t, client.fixture.mailer.messages()[0])
			signedIn, err := client.fixture.service.Verify(client.t.Context(), account.PurposeInvite, token)
			require.NoError(client.t, err)
			return signedIn.AccessToken, ""
		}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			client := newMFAClient(t, emailOn)
			accessToken, proof := test.proof(client)

			recorder := client.changePassword(accessToken, proof)

			assert.Equal(t, http.StatusOK, recorder.Code, recorder.Body.String())
		})
	}
}

func TestAWrongProofIsRefused(t *testing.T) {
	tests := []struct {
		name          string
		proof         string
		wantParameter string
	}{
		{name: "current password", proof: `"current_password":"not the password"`, wantParameter: "current_password"},
		{name: "emailed code", proof: `"nonce":"000000"`, wantParameter: "nonce"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			client := newAPIClientWithEmail(t, emailOn)
			session := client.signUp()

			recorder := client.changePassword(session.AccessToken, test.proof)

			assert.Equal(t, http.StatusBadRequest, recorder.Code)
			assert.Equal(t, detailedError{
				Error: "reauthentication_not_valid", Parameter: test.wantParameter,
				Message: "wrong current password, or wrong, used or expired reauthentication code",
			}, decodeDetailedError(t, recorder))
		})
	}
}

func TestTheCurrentPasswordSharesTheLimitOfFailedSignIns(t *testing.T) {
	client := newAPIClientWithEmail(t, emailOn)
	session := client.signUp()
	client.wrongPasswords(aliceEmail, 10)

	recorder := client.changePassword(session.AccessToken, currentPasswordJSON)

	assertTooManySignInAttempts(t, recorder, "900")
}

func TestAWrongCurrentPasswordCountsAsAFailedSignIn(t *testing.T) {
	client := newAPIClientWithEmail(t, emailOn)
	session := client.signUp()
	for range 10 {
		recorder := client.changePassword(session.AccessToken, `"current_password":"not the password"`)
		require.Equal(t, http.StatusBadRequest, recorder.Code, recorder.Body.String())
	}

	recorder := client.signInWithPassword(aliceEmail, "correct horse battery staple")

	assertTooManySignInAttempts(t, recorder, "900")
}

func TestTheEmailedCodeWorksOnce(t *testing.T) {
	client := newAPIClientWithEmail(t, emailOn)
	session := client.signUp()
	code := client.reauthenticationCode(session.AccessToken)
	first := client.changePassword(session.AccessToken, `"nonce":"`+code+`"`)
	require.Equal(t, http.StatusOK, first.Code, first.Body.String())

	recorder := client.send(http.MethodPut, "/user", `{"email":"alice@new.example.com","nonce":"`+code+`"}`, session.AccessToken)

	assert.Equal(t, http.StatusBadRequest, recorder.Code)
	assert.Equal(t, "reauthentication_not_valid", decodeDetailedError(t, recorder).Error)
}

func TestTheEmailedCodeExpiresAfterFiveMinutes(t *testing.T) {
	client := newAPIClientWithEmail(t, emailOn)
	session := client.signUp()
	code := client.reauthenticationCode(session.AccessToken)
	client.clock.Advance(5 * time.Minute)

	recorder := client.changePassword(session.AccessToken, `"nonce":"`+code+`"`)

	assert.Equal(t, http.StatusBadRequest, recorder.Code)
	assert.Equal(t, "reauthentication_not_valid", decodeDetailedError(t, recorder).Error)
}

func TestTheEmailedCodeOnlyWorksInTheSessionThatAskedForIt(t *testing.T) {
	client := newAPIClientWithEmail(t, emailOn)
	asking := client.signUp()
	code := client.reauthenticationCode(asking.AccessToken)
	other := client.signInWithPassword(aliceEmail, "correct horse battery staple")
	require.Equal(t, http.StatusOK, other.Code, other.Body.String())

	recorder := client.changePassword(decode[sessionBody](t, other).AccessToken, `"nonce":"`+code+`"`)

	assert.Equal(t, http.StatusBadRequest, recorder.Code)
	assert.Equal(t, "reauthentication_not_valid", decodeDetailedError(t, recorder).Error)
}

func TestASessionProofExpiresAfterFiveMinutes(t *testing.T) {
	tests := []struct {
		name    string
		session func(client mfaClient) sessionBody
	}{
		{name: "second factor", session: func(client mfaClient) sessionBody {
			_, session := client.verifiedSession()
			return session
		}},
		{name: "recovery link", session: func(client mfaClient) sessionBody { return client.recoverySession() }},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			client := newMFAClient(t, emailOn)
			session := test.session(client)
			client.clock.Advance(5*time.Minute + time.Second)

			recorder := client.changePassword(session.AccessToken, "")

			assert.Equal(t, http.StatusUnauthorized, recorder.Code)
			assert.Equal(t, "reauthentication_needed", decodeDetailedError(t, recorder).Error)
		})
	}
}

func TestASessionProofCoversOneChange(t *testing.T) {
	client := newMFAClient(t, emailOn)
	_, session := client.verifiedSession()
	first := client.changePassword(session.AccessToken, "")
	require.Equal(t, http.StatusOK, first.Code, first.Body.String())

	recorder := client.send(http.MethodPut, "/user", `{"email":"alice@new.example.com"}`, session.AccessToken)

	assert.Equal(t, http.StatusUnauthorized, recorder.Code)
	assert.Equal(t, "reauthentication_needed", decodeDetailedError(t, recorder).Error)
}

func TestARefusedFieldKeepsTheSessionProof(t *testing.T) {
	client := newMFAClient(t, emailOn)
	_, session := client.verifiedSession()
	refused := client.send(http.MethodPut, "/user", `{"password":"short"}`, session.AccessToken)
	require.Equal(t, http.StatusUnprocessableEntity, refused.Code, refused.Body.String())

	recorder := client.changePassword(session.AccessToken, "")

	assert.Equal(t, http.StatusOK, recorder.Code, recorder.Body.String())
}

func TestTheReauthenticationCodeGoesToTheCurrentAddress(t *testing.T) {
	client := newAPIClientWithEmail(t, emailOn)
	session := client.signUp()

	recorder := client.reauthenticate(session.AccessToken)

	require.Equal(t, http.StatusAccepted, recorder.Code, recorder.Body.String())
	sent := client.fixture.mailer.messages()
	assert.Equal(t, aliceEmail, sent[len(sent)-1].To)
	assert.Equal(t, "Your reauthentication code", sent[len(sent)-1].Subject)
}

func TestReauthenticationNeedsEmailSending(t *testing.T) {
	client := newAPIClient(t)
	session := client.signUp()

	recorder := client.reauthenticate(session.AccessToken)

	assert.Equal(t, http.StatusServiceUnavailable, recorder.Code)
	assert.Equal(t, "email_disabled", decodeDetailedError(t, recorder).Error)
}

func TestReauthenticationNeedsASignedInUser(t *testing.T) {
	client := newAPIClientWithEmail(t, emailOn)

	recorder := client.reauthenticate("")

	assert.Equal(t, http.StatusUnauthorized, recorder.Code)
}

func TestAnAnonymousUserGivesAnAddressWithoutAProof(t *testing.T) {
	client := newMFAClient(t, emailOn)
	session := client.signInAnonymously()

	update := client.send(http.MethodPut, "/user", `{"email":"alice@example.com"}`, session.AccessToken)

	assert.Equal(t, http.StatusOK, update.Code, update.Body.String())
}

func reauthenticationCodeIn(t *testing.T, message mail.Message) string {
	t.Helper()
	const marker = "enter this code: "
	start := strings.Index(message.Body, marker)
	require.GreaterOrEqual(t, start, 0, message.Body)
	return message.Body[start+len(marker) : start+len(marker)+6]
}
