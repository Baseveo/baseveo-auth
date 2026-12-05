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
)

// sendAs sends a request with the role header the gateway would set; an empty role sends none.
func (client apiClient) sendAs(role, method, target, body string) *httptest.ResponseRecorder {
	client.t.Helper()
	request := httptest.NewRequestWithContext(client.t.Context(), method, target, strings.NewReader(body))
	if role != "" {
		request.Header.Set(account.RoleHeader, role)
	}
	recorder := httptest.NewRecorder()
	client.router.ServeHTTP(recorder, request)
	return recorder
}

func (client apiClient) createUser(email string) userBody {
	client.t.Helper()
	recorder := client.sendAs("service_role", http.MethodPost, "/admin/users", `{"email":"`+email+`","password":"correct horse battery staple"}`)
	require.Equal(client.t, http.StatusCreated, recorder.Code, recorder.Body.String())
	return decode[userBody](client.t, recorder)
}

type userBody struct {
	ID        string `json:"id"`
	Email     string `json:"email"`
	CreatedAt string `json:"created_at"`
}

type usersBody struct {
	Users []userBody `json:"users"`
	Total int        `json:"total"`
}

func emailsOf(users []userBody) []string {
	emails := make([]string, len(users))
	for index, user := range users {
		emails[index] = user.Email
	}
	return emails
}

func TestAdminEndpointsNeedTheServiceRole(t *testing.T) {
	tests := []struct {
		name       string
		role       string
		wantStatus int
		wantError  string
	}{
		{name: "anonymous", role: "anon", wantStatus: http.StatusForbidden, wantError: "forbidden"},
		{name: "signed-in user", role: "authenticated", wantStatus: http.StatusForbidden, wantError: "forbidden"},
		{name: "not through the gateway", role: "", wantStatus: http.StatusUnauthorized, wantError: "missing_identity"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			client := newAPIClient(t)

			recorder := client.sendAs(test.role, http.MethodGet, "/admin/users", "")

			assert.Equal(t, test.wantStatus, recorder.Code)
			assert.Equal(t, test.wantError, decode[errorBody](t, recorder).Error)
		})
	}
}

func TestAdminCreatesAUserWhoCanThenSignIn(t *testing.T) {
	client := newAPIClient(t)

	created := client.createUser("Bob@Example.com")

	assert.Equal(t, "bob@example.com", created.Email)
	signIn := client.send(http.MethodPost, "/token?grant_type=password", `{"email":"bob@example.com","password":"correct horse battery staple"}`, "")
	assert.Equal(t, http.StatusOK, signIn.Code)
}

func TestAdminUserCreationAppliesTheSignUpRules(t *testing.T) {
	tests := []struct {
		name       string
		body       string
		wantStatus int
		wantError  string
	}{
		{name: "invalid email", body: `{"email":"nope","password":"correct horse battery staple"}`, wantStatus: http.StatusUnprocessableEntity, wantError: "invalid_email"},
		{name: "weak password", body: `{"email":"bob@example.com","password":"short"}`, wantStatus: http.StatusUnprocessableEntity, wantError: "weak_password"},
		{name: "taken email", body: `{"email":"alice@example.com","password":"correct horse battery staple"}`, wantStatus: http.StatusConflict, wantError: "email_taken"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			client := newAPIClient(t)
			client.createUser("alice@example.com")

			recorder := client.sendAs("service_role", http.MethodPost, "/admin/users", test.body)

			assert.Equal(t, test.wantStatus, recorder.Code)
			assert.Equal(t, test.wantError, decode[errorBody](t, recorder).Error)
		})
	}
}

func TestAdminListsUsersNewestFirstByPage(t *testing.T) {
	client := newAPIClient(t)
	for _, email := range []string{"first@example.com", "second@example.com", "third@example.com"} {
		client.createUser(email)
		client.clock.Advance(time.Minute)
	}

	recorder := client.sendAs("service_role", http.MethodGet, "/admin/users?page=2&per_page=2", "")

	require.Equal(t, http.StatusOK, recorder.Code)
	page := decode[usersBody](t, recorder)
	assert.Equal(t, []string{"first@example.com"}, emailsOf(page.Users))
	assert.Equal(t, 3, page.Total)
}

func TestAdminFiltersUsersByEmailIgnoringCase(t *testing.T) {
	client := newAPIClient(t)
	client.createUser("alice@example.com")
	client.createUser("bob@other.org")

	recorder := client.sendAs("service_role", http.MethodGet, "/admin/users?email=EXAMPLE", "")

	page := decode[usersBody](t, recorder)
	assert.Equal(t, []string{"alice@example.com"}, emailsOf(page.Users))
	assert.Equal(t, 1, page.Total)
}

func TestAdminRejectsInvalidPagination(t *testing.T) {
	tests := []struct {
		name  string
		query string
	}{
		{name: "page zero", query: "page=0"},
		{name: "page not a number", query: "page=two"},
		{name: "per page too large", query: "per_page=1001"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			client := newAPIClient(t)

			recorder := client.sendAs("service_role", http.MethodGet, "/admin/users?"+test.query, "")

			assert.Equal(t, http.StatusBadRequest, recorder.Code)
		})
	}
}

func TestAdminDeletesAUserAndTheirSessions(t *testing.T) {
	client := newAPIClient(t)
	session := client.signUp()

	recorder := client.sendAs("service_role", http.MethodDelete, "/admin/users/"+session.User.ID, "")

	assert.Equal(t, http.StatusNoContent, recorder.Code)
	refresh := client.send(http.MethodPost, "/token?grant_type=refresh_token", `{"refresh_token":"`+session.RefreshToken+`"}`, "")
	assert.Equal(t, http.StatusBadRequest, refresh.Code)
}

func TestAdminDeletingAnUnknownUserIsNotFound(t *testing.T) {
	client := newAPIClient(t)

	recorder := client.sendAs("service_role", http.MethodDelete, "/admin/users/unknown", "")

	assert.Equal(t, http.StatusNotFound, recorder.Code)
	assert.Equal(t, "user_not_found", decode[errorBody](t, recorder).Error)
}
