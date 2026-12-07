package account_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/baseveo/baseveo-auth/internal/account"
)

type apiClient struct {
	t       *testing.T
	router  http.Handler
	clock   *testClock
	fixture fixture
}

func newAPIClient(t *testing.T) apiClient {
	t.Helper()
	return newAPIClientWithEmail(t, emailOff)
}

func newAPIClientWithEmail(t *testing.T, mode emailMode) apiClient {
	t.Helper()
	return newAPIClientFromFixture(t, newFixtureWithEmail(t, mode))
}

func newAPIClientFromFixture(t *testing.T, fixture fixture) apiClient {
	t.Helper()
	router := http.NewServeMux()
	account.NewHandler(fixture.service, fixture.accessTokens).Register(router)
	return apiClient{t: t, router: account.WithJSONErrors(router), clock: fixture.clock, fixture: fixture}
}

func (client apiClient) send(method, target, body, accessToken string) *httptest.ResponseRecorder {
	client.t.Helper()
	request := httptest.NewRequestWithContext(client.t.Context(), method, target, strings.NewReader(body))
	if accessToken != "" {
		request.Header.Set("Authorization", "Bearer "+accessToken)
	}
	recorder := httptest.NewRecorder()
	client.router.ServeHTTP(recorder, request)
	return recorder
}

type sessionBody struct {
	AccessToken  string `json:"access_token"`
	TokenType    string `json:"token_type"`
	ExpiresIn    int64  `json:"expires_in"`
	RefreshToken string `json:"refresh_token"`
	User         struct {
		ID    string `json:"id"`
		Email string `json:"email"`
	} `json:"user"`
}

type errorBody struct {
	Error string `json:"error"`
}

func decode[T any](t *testing.T, recorder *httptest.ResponseRecorder) T {
	t.Helper()
	var body T
	require.NoError(t, json.Unmarshal(recorder.Body.Bytes(), &body), recorder.Body.String())
	return body
}

func (client apiClient) signUp() sessionBody {
	client.t.Helper()
	recorder := client.send(http.MethodPost, "/signup", `{"email":"alice@example.com","password":"correct horse battery staple"}`, "")
	require.Equal(client.t, http.StatusCreated, recorder.Code, recorder.Body.String())
	return decode[sessionBody](client.t, recorder)
}

func TestSignUpEndpointReturnsASession(t *testing.T) {
	client := newAPIClient(t)

	recorder := client.send(http.MethodPost, "/signup", `{"email":"alice@example.com","password":"correct horse battery staple"}`, "")

	assert.Equal(t, http.StatusCreated, recorder.Code)
	assert.Equal(t, "no-store", recorder.Header().Get("Cache-Control"))
	session := decode[sessionBody](t, recorder)
	assert.Equal(t, "bearer", session.TokenType)
	assert.Equal(t, int64(900), session.ExpiresIn)
	assert.Equal(t, "alice@example.com", session.User.Email)
	assert.NotEmpty(t, session.AccessToken)
	assert.NotEmpty(t, session.RefreshToken)
}

func TestEndpointsReportClientErrors(t *testing.T) {
	tests := []struct {
		name           string
		target         string
		body           string
		expectedStatus int
		expectedError  string
	}{
		{name: "malformed JSON", target: "/signup", body: `{"email":`, expectedStatus: http.StatusBadRequest, expectedError: "invalid_request"},
		{name: "unexpected field", target: "/signup", body: `{"email":"a@b.c","password":"long enough","role":"admin"}`, expectedStatus: http.StatusBadRequest, expectedError: "invalid_request"},
		{name: "invalid email", target: "/signup", body: `{"email":"nope","password":"long enough"}`, expectedStatus: http.StatusUnprocessableEntity, expectedError: "invalid_email"},
		{name: "weak password", target: "/signup", body: `{"email":"a@b.c","password":"short"}`, expectedStatus: http.StatusUnprocessableEntity, expectedError: "weak_password"},
		{name: "unsupported grant type", target: "/token?grant_type=client_credentials", body: `{}`, expectedStatus: http.StatusBadRequest, expectedError: "unsupported_grant_type"},
		{name: "wrong password", target: "/token?grant_type=password", body: `{"email":"a@b.c","password":"wrong password"}`, expectedStatus: http.StatusBadRequest, expectedError: "invalid_grant"},
		{name: "unknown refresh token", target: "/token?grant_type=refresh_token", body: `{"refresh_token":"never-issued"}`, expectedStatus: http.StatusBadRequest, expectedError: "invalid_grant"},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			client := newAPIClient(t)

			recorder := client.send(http.MethodPost, test.target, test.body, "")

			assert.Equal(t, test.expectedStatus, recorder.Code)
			assert.Equal(t, test.expectedError, decode[errorBody](t, recorder).Error)
		})
	}
}

func TestEndpointsRejectABodyOverOneMebibyte(t *testing.T) {
	client := newAPIClient(t)
	body := `{"email":"` + strings.Repeat("a", 1<<20) + `"}`

	recorder := client.send(http.MethodPost, "/signup", body, "")

	assert.Equal(t, http.StatusRequestEntityTooLarge, recorder.Code)
	assert.Equal(t, "invalid_request", decode[errorBody](t, recorder).Error)
}

func TestErrorsAreNeverCached(t *testing.T) {
	tests := []struct {
		name   string
		method string
		target string
		body   string
	}{
		{name: "unreadable body", method: http.MethodPost, target: "/signup", body: `{"email":`},
		{name: "unknown route", method: http.MethodGet, target: "/settings"},
		{name: "method not allowed", method: http.MethodDelete, target: "/signup"},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			client := newAPIClient(t)

			recorder := client.send(test.method, test.target, test.body, "")

			assert.Equal(t, "no-store", recorder.Header().Get("Cache-Control"))
		})
	}
}

func TestSignUpEndpointRejectsATakenEmailWithConflict(t *testing.T) {
	client := newAPIClient(t)
	client.signUp()

	recorder := client.send(http.MethodPost, "/signup", `{"email":"alice@example.com","password":"another long password"}`, "")

	assert.Equal(t, http.StatusConflict, recorder.Code)
	assert.Equal(t, "email_taken", decode[errorBody](t, recorder).Error)
}

func TestTokenEndpointSignsInWithPassword(t *testing.T) {
	client := newAPIClient(t)
	signedUp := client.signUp()

	recorder := client.send(http.MethodPost, "/token?grant_type=password", `{"email":"alice@example.com","password":"correct horse battery staple"}`, "")

	assert.Equal(t, http.StatusOK, recorder.Code)
	assert.Equal(t, signedUp.User.ID, decode[sessionBody](t, recorder).User.ID)
}

func TestTokenEndpointRefreshesASession(t *testing.T) {
	client := newAPIClient(t)
	signedUp := client.signUp()

	recorder := client.send(http.MethodPost, "/token?grant_type=refresh_token", `{"refresh_token":"`+signedUp.RefreshToken+`"}`, "")

	assert.Equal(t, http.StatusOK, recorder.Code)
	assert.NotEqual(t, signedUp.RefreshToken, decode[sessionBody](t, recorder).RefreshToken)
}

func TestUserEndpointReturnsTheSignedInUser(t *testing.T) {
	client := newAPIClient(t)
	signedUp := client.signUp()

	recorder := client.send(http.MethodGet, "/user", "", signedUp.AccessToken)

	assert.Equal(t, http.StatusOK, recorder.Code)
	assert.JSONEq(t, `"alice@example.com"`, mustField(t, recorder, "email"))
}

func TestProtectedEndpointsRejectMissingOrInvalidAccessTokens(t *testing.T) {
	tests := []struct {
		name        string
		method      string
		target      string
		accessToken string
	}{
		{name: "user without token", method: http.MethodGet, target: "/user", accessToken: ""},
		{name: "user with forged token", method: http.MethodGet, target: "/user", accessToken: "not.a.jwt"},
		{name: "logout without token", method: http.MethodPost, target: "/logout", accessToken: ""},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			client := newAPIClient(t)

			recorder := client.send(test.method, test.target, "", test.accessToken)

			assert.Equal(t, http.StatusUnauthorized, recorder.Code)
			assert.Equal(t, `Bearer error="invalid_token"`, recorder.Header().Get("WWW-Authenticate"))
		})
	}
}

func TestLogoutEndpointStopsTheRefreshToken(t *testing.T) {
	client := newAPIClient(t)
	signedUp := client.signUp()

	logout := client.send(http.MethodPost, "/logout", "", signedUp.AccessToken)
	refresh := client.send(http.MethodPost, "/token?grant_type=refresh_token", `{"refresh_token":"`+signedUp.RefreshToken+`"}`, "")

	assert.Equal(t, http.StatusNoContent, logout.Code)
	assert.Equal(t, http.StatusBadRequest, refresh.Code)
}

func mustField(t *testing.T, recorder *httptest.ResponseRecorder, field string) string {
	t.Helper()
	var body map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(recorder.Body.Bytes(), &body))
	return string(body[field])
}
