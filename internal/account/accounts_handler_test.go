package account_test

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestAUserIsAnsweredWithEveryFieldOfDecision0018(t *testing.T) {
	client := newAPIClient(t)

	recorder := client.send(http.MethodPost, "/signup", `{"email":"alice@example.com","password":"correct horse battery staple","data":{"name":"Alice"}}`, "")

	require.Equal(t, http.StatusCreated, recorder.Code, recorder.Body.String())
	user := decode[struct {
		User map[string]any `json:"user"`
	}](t, recorder).User
	assert.Equal(t, map[string]any{
		"id": user["id"], "email": "alice@example.com", "new_email": nil,
		"created_at": "2026-12-04T10:00:00Z", "updated_at": "2026-12-04T10:00:00Z", "email_confirmed_at": nil,
		"last_sign_in_at": "2026-12-04T10:00:00Z", "banned_until": nil, "deleted_at": nil,
		"user_metadata": map[string]any{"name": "Alice"},
		"app_metadata":  map[string]any{"provider": "email", "providers": []any{"email"}},
		"is_anonymous":  false, "factors": []any{},
	}, user)
}

func TestUserUpdatesNameTheFieldAtFault(t *testing.T) {
	tests := []struct {
		name     string
		body     string
		expected detailedError
	}{
		{
			name:     "nothing to update",
			body:     `{}`,
			expected: detailedError{Error: "invalid_request", Reason: "empty_update", Message: "send at least one of password, email and data", Expected: []string{"password", "email", "data"}},
		},
		{
			name: "metadata too large",
			body: `{"data":{"bio":"` + strings.Repeat("a", 1024) + `"}}`,
			expected: detailedError{
				Error: "invalid_request", Reason: "metadata_too_large", Parameter: "data",
				Message: "data takes 1034 bytes in compact JSON, over the limit of 1024",
			},
		},
		{
			name:     "data that is not an object",
			body:     `{"data":["Alice"]}`,
			expected: detailedError{Error: "invalid_request", Reason: "invalid_field_type", Parameter: "data", Message: `field "data" must be an object`, Position: 0},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			client := newAPIClient(t)
			session := client.signUp()

			recorder := client.send(http.MethodPut, "/user", test.body, session.AccessToken)

			assert.Equal(t, http.StatusBadRequest, recorder.Code)
			assert.Equal(t, test.expected, decodeDetailedError(t, recorder))
		})
	}
}

func TestAnEmailChangeAskedTooSoonSaysWhenToRetry(t *testing.T) {
	client := newAPIClientWithEmail(t, emailOn)
	session := client.signUp()
	first := client.send(http.MethodPut, "/user", `{"email":"alice@new.example.com","current_password":"correct horse battery staple"}`, session.AccessToken)
	require.Equal(t, http.StatusOK, first.Code, first.Body.String())

	recorder := client.send(http.MethodPut, "/user", `{"email":"alice@other.example.com","current_password":"correct horse battery staple"}`, session.AccessToken)

	assert.Equal(t, http.StatusTooManyRequests, recorder.Code)
	assert.Equal(t, "60", recorder.Header().Get("Retry-After"))
	assert.Equal(t, detailedError{
		Error: "rate_limited", Reason: "email_sent_recently", Parameter: "email",
		Message: "an email change link was sent less than 60 seconds ago",
	}, decodeDetailedError(t, recorder))
}

func TestSignOutRefusesAnUnknownScope(t *testing.T) {
	client := newAPIClient(t)
	session := client.signUp()

	recorder := client.send(http.MethodPost, "/logout?scope=everywhere", "", session.AccessToken)

	assert.Equal(t, http.StatusBadRequest, recorder.Code)
	assert.Equal(t, detailedError{
		Error: "invalid_request", Reason: "unknown_scope", Message: "scope must be one of local, global, others",
		Parameter: "scope", Expected: []string{"local", "global", "others"}, Suggestion: "",
	}, decodeDetailedError(t, recorder))
}

func TestSettingsArePublic(t *testing.T) {
	client := newAPIClientWithEmail(t, emailOn)

	recorder := client.send(http.MethodGet, "/settings", "", "")

	assert.Equal(t, http.StatusOK, recorder.Code)
	assert.JSONEq(t, `{"providers":["email"],"signup_enabled":true,"email_enabled":true,"email_confirmation_required":false,"mfa_enabled":false,"anonymous_sign_in_enabled":false,"password_min_length":15}`, recorder.Body.String())
}

func TestABannedUserIsToldSoAfterTheRightPassword(t *testing.T) {
	client := newAPIClient(t)
	session := client.signUp()
	ban := client.sendAs("service_role", http.MethodPut, "/admin/users/"+session.User.ID, `{"ban_duration":"24h"}`)
	require.Equal(t, http.StatusOK, ban.Code, ban.Body.String())

	recorder := client.send(http.MethodPost, "/token?grant_type=password", `{"email":"alice@example.com","password":"correct horse battery staple"}`, "")

	assert.Equal(t, http.StatusForbidden, recorder.Code)
	assert.Equal(t, "user_banned", decode[errorBody](t, recorder).Error)
	assert.Contains(t, ban.Body.String(), `"banned_until":"`+client.clock.Now().Add(24*time.Hour).UTC().Format(time.RFC3339)+`"`)
}

func TestAdministrationRefusesMalformedChoices(t *testing.T) {
	tests := []struct {
		name     string
		method   string
		target   string
		body     string
		expected detailedError
	}{
		{
			name: "ban duration", method: http.MethodPut, target: "/admin/users/{id}", body: `{"ban_duration":"forever"}`,
			expected: detailedError{
				Error: "invalid_request", Reason: "invalid_duration", Parameter: "ban_duration",
				Message: "ban_duration must be a positive duration such as 24h or 30m, or none to lift the ban",
			},
		},
		{
			name: "soft deletion flag", method: http.MethodDelete, target: "/admin/users/{id}?soft=maybe",
			expected: detailedError{
				Error: "invalid_request", Reason: "invalid_boolean", Message: "soft must be true or false",
				Parameter: "soft", Expected: []string{"true", "false"},
			},
		},
		{
			name: "reserved app_metadata key", method: http.MethodPut, target: "/admin/users/{id}", body: `{"app_metadata":{"provider":"github"}}`,
			expected: detailedError{
				Error: "invalid_request", Reason: "reserved_metadata_key", Parameter: "app_metadata",
				Message: "provider and providers are kept by the service",
			},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			client := newAPIClient(t)
			session := client.signUp()

			recorder := client.sendAs("service_role", test.method, strings.Replace(test.target, "{id}", session.User.ID, 1), test.body)

			assert.Equal(t, http.StatusBadRequest, recorder.Code)
			assert.Equal(t, test.expected, decodeDetailedError(t, recorder))
		})
	}
}

func TestASoftlyDeletedUserStillShowsToTheAdministrator(t *testing.T) {
	client := newAPIClient(t)
	session := client.signUp()
	deleted := client.sendAs("service_role", http.MethodDelete, "/admin/users/"+session.User.ID+"?soft=true", "")
	require.Equal(t, http.StatusNoContent, deleted.Code, deleted.Body.String())

	recorder := client.sendAs("service_role", http.MethodGet, "/admin/users/"+session.User.ID, "")

	assert.Equal(t, http.StatusOK, recorder.Code)
	user := decode[map[string]any](t, recorder)
	assert.Equal(t, session.User.ID+"@deleted.invalid", user["email"])
	assert.Equal(t, "2026-12-04T10:00:00Z", user["deleted_at"])
}

func TestAGeneratedLinkComesBackInsteadOfBeingSent(t *testing.T) {
	client := newAPIClientWithEmail(t, emailOn)
	client.signUp()

	recorder := client.sendAs("service_role", http.MethodPost, "/admin/generate_link", `{"type":"recovery","email":"alice@example.com"}`)

	assert.Equal(t, http.StatusOK, recorder.Code, recorder.Body.String())
	link := decode[struct {
		ActionLink       string `json:"action_link"`
		EmailOTP         string `json:"email_otp"`
		VerificationType string `json:"verification_type"`
		User             struct {
			Email string `json:"email"`
		} `json:"user"`
	}](t, recorder)
	assert.True(t, strings.HasPrefix(link.ActionLink, "https://app.example.com/auth/callback?"), link.ActionLink)
	assert.Contains(t, link.ActionLink, "type=recovery")
	assert.Len(t, link.EmailOTP, 6)
	assert.Equal(t, "recovery", link.VerificationType)
	assert.Equal(t, "alice@example.com", link.User.Email)
}

func TestAnInvitationNeedsTheServiceRoleAndCreatesTheUser(t *testing.T) {
	client := newAPIClientWithEmail(t, emailOn)

	refused := client.sendAs("anon", http.MethodPost, "/invite", `{"email":"bob@example.com"}`)
	created := client.sendAs("service_role", http.MethodPost, "/invite", `{"email":"bob@example.com","data":{"team":"ops"}}`)

	assert.Equal(t, http.StatusForbidden, refused.Code)
	assert.Equal(t, http.StatusCreated, created.Code, created.Body.String())
	assert.Contains(t, created.Body.String(), `"user_metadata":{"team":"ops"}`)
}
