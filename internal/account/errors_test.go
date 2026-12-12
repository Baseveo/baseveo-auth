package account_test

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/baseveo/baseveo-auth/internal/account"
)

// detailedError is the error format every service shares.
type detailedError struct {
	Error      string   `json:"error"`
	Reason     string   `json:"reason"`
	Message    string   `json:"message"`
	Parameter  string   `json:"parameter"`
	Position   int      `json:"position"`
	Expected   []string `json:"expected"`
	Suggestion string   `json:"suggestion"`
}

func decodeDetailedError(t *testing.T, recorder *httptest.ResponseRecorder) detailedError {
	t.Helper()
	return decode[detailedError](t, recorder)
}

func TestWrongPasswordAndUnknownEmailGiveTheSameReason(t *testing.T) {
	client := newAPIClient(t)
	client.signUp()

	wrongPassword := client.send(http.MethodPost, "/token?grant_type=password", `{"email":"alice@example.com","password":"not the right one"}`, "")
	unknownEmail := client.send(http.MethodPost, "/token?grant_type=password", `{"email":"nobody@example.com","password":"not the right one"}`, "")

	assert.Equal(t, http.StatusBadRequest, wrongPassword.Code)
	assert.Equal(t, decodeDetailedError(t, wrongPassword), decodeDetailedError(t, unknownEmail))
	assert.Equal(t, detailedError{Error: "invalid_grant", Reason: "invalid_credentials", Message: "invalid email or password"}, decodeDetailedError(t, wrongPassword))
}

func TestRefreshFailuresSayWhyTheSessionCannotGoOn(t *testing.T) {
	tests := []struct {
		name           string
		prepare        func(client apiClient, signedUp sessionBody) string
		expectedReason string
	}{
		{
			name:           "unknown token",
			prepare:        func(apiClient, sessionBody) string { return "never-issued" },
			expectedReason: "unknown_refresh_token",
		},
		{
			name: "token used twice",
			prepare: func(client apiClient, signedUp sessionBody) string {
				client.send(http.MethodPost, "/token?grant_type=refresh_token", `{"refresh_token":"`+signedUp.RefreshToken+`"}`, "")
				return signedUp.RefreshToken
			},
			expectedReason: "refresh_token_reused",
		},
		{
			name: "expired token",
			prepare: func(client apiClient, signedUp sessionBody) string {
				client.clock.Advance(testRefreshTokenLifetime)
				return signedUp.RefreshToken
			},
			expectedReason: "refresh_token_expired",
		},
		{
			name: "signed out",
			prepare: func(client apiClient, signedUp sessionBody) string {
				client.send(http.MethodPost, "/logout", "", signedUp.AccessToken)
				return signedUp.RefreshToken
			},
			expectedReason: "session_revoked",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			client := newAPIClient(t)
			refreshToken := test.prepare(client, client.signUp())

			recorder := client.send(http.MethodPost, "/token?grant_type=refresh_token", `{"refresh_token":"`+refreshToken+`"}`, "")

			assert.Equal(t, http.StatusBadRequest, recorder.Code)
			body := decodeDetailedError(t, recorder)
			assert.Equal(t, "invalid_grant", body.Error)
			assert.Equal(t, test.expectedReason, body.Reason)
		})
	}
}

func TestLinkFailuresSayWhetherTheLinkWasUsedOrExpired(t *testing.T) {
	tests := []struct {
		name           string
		prepare        func(client apiClient, token string)
		expectedReason string
	}{
		{name: "used link", prepare: func(client apiClient, token string) {
			client.send(http.MethodPost, "/verify", `{"type":"magiclink","token":"`+token+`"}`, "")
		}, expectedReason: "link_used"},
		{name: "expired link", prepare: func(client apiClient, _ string) {
			client.clock.Advance(time.Hour)
		}, expectedReason: "link_expired"},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			client := newAPIClientWithEmail(t, emailOn)
			token, _ := requestMagicLink(t, client.fixture)
			test.prepare(client, token)

			recorder := client.send(http.MethodPost, "/verify", `{"type":"magiclink","token":"`+token+`"}`, "")

			assert.Equal(t, http.StatusBadRequest, recorder.Code)
			body := decodeDetailedError(t, recorder)
			assert.Equal(t, "invalid_link", body.Error)
			assert.Equal(t, test.expectedReason, body.Reason)
		})
	}
}

func TestUnknownLinkTokensHaveTheirOwnReason(t *testing.T) {
	client := newAPIClientWithEmail(t, emailOn)

	recorder := client.send(http.MethodPost, "/verify", `{"type":"magiclink","token":"never-issued"}`, "")

	assert.Equal(t, "unknown_link", decodeDetailedError(t, recorder).Reason)
}

func TestCodeFailuresNeverRevealWhetherTheAddressHasAnAccount(t *testing.T) {
	client := newAPIClientWithEmail(t, emailOn)
	_, code := requestMagicLink(t, client.fixture)

	wrongCode := client.send(http.MethodPost, "/verify", `{"type":"magiclink","email":"`+bobEmail+`","code":"`+otherCode(code)+`"}`, "")
	unknownAddress := client.send(http.MethodPost, "/verify", `{"type":"magiclink","email":"nobody@example.com","code":"`+code+`"}`, "")

	assert.Equal(t, http.StatusBadRequest, wrongCode.Code)
	assert.Equal(t, decodeDetailedError(t, wrongCode), decodeDetailedError(t, unknownAddress))
	assert.Equal(t, "invalid_code", decodeDetailedError(t, wrongCode).Reason)
}

func TestWeakPasswordsSayWhichRuleTheyBreak(t *testing.T) {
	tests := []struct {
		name           string
		password       string
		expectedReason string
	}{
		{name: "too short", password: "short", expectedReason: "password_too_short"},
		{name: "fourteen characters", password: "abcdefghijklmn", expectedReason: "password_too_short"},
		{name: "too long", password: string(make([]byte, 300)), expectedReason: "password_too_long"},
		{name: "common", password: "PasswordPassword", expectedReason: "password_too_common"},
		{name: "the email address", password: "Alice@Example.com", expectedReason: "password_contains_email"},
		{name: "the mailbox name", password: "my secret is alice forever", expectedReason: "password_contains_email"},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			client := newAPIClient(t)

			recorder := client.send(http.MethodPost, "/signup", `{"email":"alice@example.com","password":"`+jsonZeroBytes(test.password)+`"}`, "")

			assert.Equal(t, http.StatusUnprocessableEntity, recorder.Code)
			body := decodeDetailedError(t, recorder)
			assert.Equal(t, "weak_password", body.Error)
			assert.Equal(t, test.expectedReason, body.Reason)
			assert.Equal(t, "password", body.Parameter)
		})
	}
}

func TestTheMinimumPasswordLengthIsConfigurable(t *testing.T) {
	tests := []struct {
		name           string
		password       string
		expectedStatus int
		expectedReason string
	}{
		{name: "one character short", password: "tapir lak", expectedStatus: http.StatusUnprocessableEntity, expectedReason: "password_too_short"},
		{name: "at the minimum", password: "tapir lake", expectedStatus: http.StatusCreated},
		{name: "at the minimum but leaked", password: "1234567890", expectedStatus: http.StatusUnprocessableEntity, expectedReason: "password_too_common"},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			client := newAPIClientFromFixture(t, newFixtureWith(t, emailOff, func(dependencies *account.Dependencies) {
				dependencies.PasswordMinLength = 10
			}))

			recorder := client.send(http.MethodPost, "/signup", `{"email":"alice@example.com","password":"`+test.password+`"}`, "")

			require.Equal(t, test.expectedStatus, recorder.Code, recorder.Body.String())
			if test.expectedReason != "" {
				body := decodeDetailedError(t, recorder)
				assert.Equal(t, test.expectedReason, body.Reason)
			}
		})
	}
}

func TestATooShortPasswordIsToldTheConfiguredMinimum(t *testing.T) {
	client := newAPIClientFromFixture(t, newFixtureWith(t, emailOff, func(dependencies *account.Dependencies) {
		dependencies.PasswordMinLength = 12
	}))

	recorder := client.send(http.MethodPost, "/signup", `{"email":"alice@example.com","password":"tapir lake"}`, "")

	assert.Equal(t, http.StatusUnprocessableEntity, recorder.Code)
	assert.Equal(t, "password too weak: use at least 12 characters", decodeDetailedError(t, recorder).Message)
}

// jsonZeroBytes writes the zero bytes of a generated password as a JSON-safe letter.
func jsonZeroBytes(password string) string {
	letters := []byte(password)
	for index, letter := range letters {
		if letter == 0 {
			letters[index] = 'a'
		}
	}
	return string(letters)
}

func TestInvalidEmailsNameTheField(t *testing.T) {
	client := newAPIClient(t)

	recorder := client.send(http.MethodPost, "/signup", `{"email":"not-an-address","password":"correct horse battery staple"}`, "")

	assert.Equal(t, detailedError{Error: "invalid_email", Message: "invalid email address", Parameter: "email"}, decodeDetailedError(t, recorder))
}

func TestMalformedBodiesSayWhatIsWrongAndWhere(t *testing.T) {
	tests := []struct {
		name     string
		body     string
		expected detailedError
	}{
		{
			name: "mistyped field",
			body: `{"emial":"alice@example.com","password":"correct horse battery staple"}`,
			expected: detailedError{
				Error: "invalid_request", Reason: "unknown_field", Message: `unknown field "emial"`,
				Parameter: "emial", Expected: []string{"email", "password", "data", "redirect_to"}, Suggestion: "email",
			},
		},
		{
			name: "field of the wrong type",
			body: `{"email":"alice@example.com","password":12345678}`,
			expected: detailedError{
				Error: "invalid_request", Reason: "invalid_field_type", Message: `field "password" must be a string`, Parameter: "password",
			},
		},
		{
			name: "broken JSON",
			body: `{"email":"alice@example.com",}`,
			expected: detailedError{
				Error: "invalid_request", Reason: "invalid_json", Message: "request body must be a JSON object", Parameter: "body", Position: 30,
			},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			client := newAPIClient(t)

			recorder := client.send(http.MethodPost, "/signup", test.body, "")

			assert.Equal(t, http.StatusBadRequest, recorder.Code)
			assert.Equal(t, test.expected, decodeDetailedError(t, recorder))
		})
	}
}

func TestUnknownChoicesListWhatIsAccepted(t *testing.T) {
	tests := []struct {
		name     string
		target   string
		body     string
		expected detailedError
	}{
		{
			name:   "grant type",
			target: "/token?grant_type=pasword",
			body:   `{}`,
			expected: detailedError{
				Error: "unsupported_grant_type", Reason: "", Message: "grant_type must be password, refresh_token or pkce",
				Parameter: "grant_type", Expected: []string{"password", "refresh_token", "pkce"}, Suggestion: "password",
			},
		},
		{
			name:   "link type",
			target: "/verify",
			body:   `{"type":"sigup","token":"x"}`,
			expected: detailedError{
				Error: "invalid_request", Reason: "unknown_link_type", Message: "type must be one of signup, recovery, magiclink, email_change, invite",
				Parameter: "type", Expected: []string{"signup", "recovery", "magiclink", "email_change", "invite"}, Suggestion: "signup",
			},
		},
		{
			name:   "token and code together",
			target: "/verify",
			body:   `{"type":"signup","token":"x","email":"alice@example.com","code":"123456"}`,
			expected: detailedError{
				Error: "invalid_request", Reason: "invalid_field_combination", Message: "send either token, or email and code",
				Expected: []string{"token", "email, code"},
			},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			client := newAPIClientWithEmail(t, emailOn)

			recorder := client.send(http.MethodPost, test.target, test.body, "")

			assert.Equal(t, http.StatusBadRequest, recorder.Code)
			assert.Equal(t, test.expected, decodeDetailedError(t, recorder))
		})
	}
}

func TestAccessTokenFailuresSayWhetherToRefresh(t *testing.T) {
	tests := []struct {
		name           string
		accessToken    func(client apiClient) string
		expectedReason string
	}{
		{name: "missing", accessToken: func(apiClient) string { return "" }, expectedReason: "missing_token"},
		{name: "forged", accessToken: func(apiClient) string { return "not.a.jwt" }, expectedReason: "invalid_token"},
		{name: "expired", accessToken: func(client apiClient) string {
			signedUp := client.signUp()
			client.clock.Advance(testAccessTokenLifetime + time.Minute)
			return signedUp.AccessToken
		}, expectedReason: "token_expired"},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			client := newAPIClient(t)
			accessToken := test.accessToken(client)

			recorder := client.send(http.MethodGet, "/user", "", accessToken)

			assert.Equal(t, http.StatusUnauthorized, recorder.Code)
			body := decodeDetailedError(t, recorder)
			assert.Equal(t, "invalid_token", body.Error)
			assert.Equal(t, test.expectedReason, body.Reason)
		})
	}
}

func TestAWrongPKCEVerifierIsNamedAsSuch(t *testing.T) {
	fixture, _ := newFixtureWithOAuth(t)
	client := newAPIClientFromFixture(t, fixture)
	authCode := finishOAuth(t, fixture)

	recorder := client.send(http.MethodPost, "/token?grant_type=pkce", `{"auth_code":"`+authCode+`","code_verifier":"a-wrong-verifier-of-at-least-forty-three-characters"}`, "")

	assert.Equal(t, http.StatusBadRequest, recorder.Code)
	assert.Equal(t, "code_verifier_mismatch", decodeDetailedError(t, recorder).Reason)
}

func TestUnknownOAuthProvidersListTheConfiguredOnes(t *testing.T) {
	fixture, _ := newFixtureWithOAuth(t)
	client := newAPIClientFromFixture(t, fixture)

	recorder := client.send(http.MethodGet, "/authorize?provider=githb&code_challenge="+testCodeChallenge+"&code_challenge_method=S256", "", "")

	assert.Equal(t, http.StatusBadRequest, recorder.Code)
	assert.Equal(t, detailedError{
		Error: "unsupported_provider", Message: "unknown or unconfigured OAuth provider",
		Parameter: "provider", Expected: []string{"github"}, Suggestion: "github",
	}, decodeDetailedError(t, recorder))
}

func TestInvalidAdminPagingNamesTheParameter(t *testing.T) {
	client := newAPIClient(t)
	request := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/admin/users?per_page=all", nil)
	request.Header.Set("X-Baseveo-Role", "service_role")
	recorder := httptest.NewRecorder()

	client.router.ServeHTTP(recorder, request)

	assert.Equal(t, http.StatusBadRequest, recorder.Code)
	body := decodeDetailedError(t, recorder)
	assert.Equal(t, "invalid_integer", body.Reason)
	assert.Equal(t, "per_page", body.Parameter)
}

func TestUnknownRoutesAndMethodsAnswerInJSON(t *testing.T) {
	tests := []struct {
		name           string
		method         string
		target         string
		expectedStatus int
		expected       detailedError
		expectedAllow  string
	}{
		{
			name: "unknown route", method: http.MethodGet, target: "/preferences", expectedStatus: http.StatusNotFound,
			expected: detailedError{Error: "not_found", Reason: "unknown_route", Message: "no route GET /preferences"},
		},
		{
			name: "method not accepted", method: http.MethodDelete, target: "/user", expectedStatus: http.StatusMethodNotAllowed,
			expected:      detailedError{Error: "method_not_allowed", Message: "DELETE is not accepted on /user", Expected: []string{"GET", "HEAD", "PUT"}},
			expectedAllow: "GET, HEAD, PUT",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			client := newAPIClient(t)

			recorder := client.send(test.method, test.target, "", "")

			require.Equal(t, test.expectedStatus, recorder.Code)
			assert.Equal(t, "application/json", recorder.Header().Get("Content-Type"))
			assert.Equal(t, test.expected, decodeDetailedError(t, recorder))
			assert.Equal(t, test.expectedAllow, recorder.Header().Get("Allow"))
		})
	}
}
