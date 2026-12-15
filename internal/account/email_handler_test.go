package account_test

import (
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const aliceCredentials = `{"email":"alice@example.com","password":"correct horse battery staple"}`

func TestSignUpEndpointAnswers202WithoutASessionWhenConfirmationIsRequired(t *testing.T) {
	client := newAPIClientWithEmail(t, emailConfirmationRequired)

	recorder := client.send(http.MethodPost, "/signup", aliceCredentials, "")

	assert.Equal(t, http.StatusAccepted, recorder.Code)
	assert.JSONEq(t, `{"confirmation_sent":true}`, recorder.Body.String())
}

func TestSignUpEndpointAnswersTheSameForATakenEmailWhenConfirmationIsRequired(t *testing.T) {
	client := newAPIClientWithEmail(t, emailConfirmationRequired)
	client.send(http.MethodPost, "/signup", aliceCredentials, "")

	recorder := client.send(http.MethodPost, "/signup", aliceCredentials, "")

	assert.Equal(t, http.StatusAccepted, recorder.Code)
	assert.JSONEq(t, `{"confirmation_sent":true}`, recorder.Body.String())
}

func TestTokenEndpointReportsAnUnconfirmedEmail(t *testing.T) {
	client := newAPIClientWithEmail(t, emailConfirmationRequired)
	client.send(http.MethodPost, "/signup", aliceCredentials, "")

	recorder := client.send(http.MethodPost, "/token?grant_type=password", aliceCredentials, "")

	assert.Equal(t, http.StatusBadRequest, recorder.Code)
	assert.Equal(t, "email_not_confirmed", decode[errorBody](t, recorder).Error)
}

func TestVerifyEndpointExchangesALinkForASession(t *testing.T) {
	client := newAPIClientWithEmail(t, emailConfirmationRequired)
	client.send(http.MethodPost, "/signup", aliceCredentials, "")
	_, token := linkToken(t, client.fixture.mailer.messages()[0])

	recorder := client.send(http.MethodPost, "/verify", `{"type":"signup","token":"`+token+`"}`, "")

	require.Equal(t, http.StatusOK, recorder.Code, recorder.Body.String())
	session := decode[sessionBody](t, recorder)
	assert.Equal(t, "alice@example.com", session.User.Email)
	assert.NotEmpty(t, session.RefreshToken)
}

func TestVerifyEndpointRejectsBadLinks(t *testing.T) {
	tests := []struct {
		name          string
		body          string
		expectedError string
	}{
		{name: "unknown token", body: `{"type":"signup","token":"never-issued"}`, expectedError: "invalid_link"},
		{name: "unknown type", body: `{"type":"invitation","token":"never-issued"}`, expectedError: "invalid_request"},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			client := newAPIClientWithEmail(t, emailOn)

			recorder := client.send(http.MethodPost, "/verify", test.body, "")

			assert.Equal(t, http.StatusBadRequest, recorder.Code)
			assert.Equal(t, test.expectedError, decode[errorBody](t, recorder).Error)
		})
	}
}

func TestRecoverEndpointAnswers202ForAnyAddress(t *testing.T) {
	client := newAPIClientWithEmail(t, emailOn)

	recorder := client.send(http.MethodPost, "/recover", `{"email":"bob@example.com"}`, "")

	assert.Equal(t, http.StatusAccepted, recorder.Code)
	assert.Empty(t, recorder.Body.String())
}

func TestEmailEndpointsAnswer503WhenEmailIsOff(t *testing.T) {
	tests := []struct {
		name   string
		target string
	}{
		{name: "resend", target: "/resend"},
		{name: "recover", target: "/recover"},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			client := newAPIClient(t)

			recorder := client.send(http.MethodPost, test.target, `{"email":"alice@example.com"}`, "")

			assert.Equal(t, http.StatusServiceUnavailable, recorder.Code)
			assert.Equal(t, "email_disabled", decode[errorBody](t, recorder).Error)
		})
	}
}

func TestUpdateUserEndpointChangesThePassword(t *testing.T) {
	client := newAPIClient(t)
	session := client.signUp()

	recorder := client.send(http.MethodPut, "/user", `{"password":"a brand new long password","current_password":"correct horse battery staple"}`, session.AccessToken)

	assert.Equal(t, http.StatusOK, recorder.Code, recorder.Body.String())
	signIn := client.send(http.MethodPost, "/token?grant_type=password", `{"email":"alice@example.com","password":"a brand new long password"}`, "")
	assert.Equal(t, http.StatusOK, signIn.Code)
}

func TestUpdateUserEndpointNeedsAnAccessToken(t *testing.T) {
	client := newAPIClient(t)

	recorder := client.send(http.MethodPut, "/user", `{"password":"a brand new long password"}`, "")

	assert.Equal(t, http.StatusUnauthorized, recorder.Code)
}

func TestCurrentUserEndpointShowsWhenTheEmailWasConfirmed(t *testing.T) {
	client := newAPIClientWithEmail(t, emailOn)
	session := client.signUp()

	unconfirmed := client.send(http.MethodGet, "/user", "", session.AccessToken)

	assert.Contains(t, unconfirmed.Body.String(), `"email_confirmed_at":null`)
}
