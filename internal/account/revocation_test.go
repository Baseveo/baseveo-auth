package account_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/baseveo/baseveo-auth/internal/accesstoken"
	"github.com/baseveo/baseveo-auth/internal/account"
)

// interruptedStore runs interrupt between the moment a sign-in checked its proof and the moment
// it opens the session.
type interruptedStore struct {
	account.Store
	interrupt func()
}

func (store *interruptedStore) run() {
	if interrupt := store.interrupt; interrupt != nil {
		store.interrupt = nil
		interrupt()
	}
}

func (store *interruptedStore) StartSession(ctx context.Context, session account.NewSession) (account.Session, error) {
	store.run()
	return store.Store.StartSession(ctx, session)
}

func (store *interruptedStore) StartApplicationSession(ctx context.Context, session account.NewApplicationSession) error {
	store.run()
	return store.Store.StartApplicationSession(ctx, session)
}

func newInterruptedClient(t *testing.T, mode emailMode) (applicationClient, *interruptedStore) {
	t.Helper()
	store := &interruptedStore{}
	fixture := newFixtureWith(t, mode, func(dependencies *account.Dependencies) {
		store.Store = dependencies.Store
		dependencies.Store = store
		dependencies.AnonymousSignInEnabled = true
	})
	return applicationClient{mfaClient: mfaClient{apiClient: newAPIClientFromFixture(t, fixture)}, name: testApplication}, store
}

func requireSessionRevoked(t *testing.T, recorder *httptest.ResponseRecorder) {
	t.Helper()
	require.Equal(t, http.StatusBadRequest, recorder.Code, recorder.Body.String())
	body := decode[detailedError](t, recorder)
	require.Equal(t, "invalid_grant", body.Error)
	require.Equal(t, "session_revoked", body.Reason)
}

func TestASignInUnderWayDoesNotEscapeTheEndOfTheSessions(t *testing.T) {
	ban, noBan, changedPassword := time.Hour, time.Duration(0), newPassword
	tests := []struct {
		name string
		end  func(ctx context.Context, service *account.Service, user string, current accesstoken.Claims) error
	}{
		{name: "sign-out everywhere", end: func(ctx context.Context, service *account.Service, user string, current accesstoken.Claims) error {
			return service.SignOut(ctx, user, current.SessionID, account.SignOutGlobal)
		}},
		{name: "sign-out of the others", end: func(ctx context.Context, service *account.Service, user string, current accesstoken.Claims) error {
			return service.SignOut(ctx, user, current.SessionID, account.SignOutOthers)
		}},
		{name: "password change", end: func(ctx context.Context, service *account.Service, _ string, current accesstoken.Claims) error {
			_, err := service.UpdateUser(ctx, account.NewCaller(current), account.UserUpdate{Password: &changedPassword, CurrentPassword: alicePassword})
			return err
		}},
		{name: "password change by an administrator", end: func(ctx context.Context, service *account.Service, user string, _ accesstoken.Claims) error {
			_, err := service.UpdateUserAsAdmin(ctx, user, account.AdminUpdate{Password: &changedPassword})
			return err
		}},
		{name: "ban, even lifted at once", end: func(ctx context.Context, service *account.Service, user string, _ accesstoken.Claims) error {
			if _, err := service.UpdateUserAsAdmin(ctx, user, account.AdminUpdate{Ban: &ban}); err != nil {
				return err
			}
			_, err := service.UpdateUserAsAdmin(ctx, user, account.AdminUpdate{Ban: &noBan})
			return err
		}},
		{name: "soft deletion", end: func(ctx context.Context, service *account.Service, user string, _ accesstoken.Claims) error {
			return service.DeleteUser(ctx, user, true)
		}},
		{name: "deletion", end: func(ctx context.Context, service *account.Service, user string, _ accesstoken.Claims) error {
			return service.DeleteUser(ctx, user, false)
		}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			for _, kind := range []string{"tokens", "application"} {
				t.Run(kind, func(t *testing.T) {
					client, store := newInterruptedClient(t, emailOff)
					browser := client.signUp()
					store.interrupt = func() {
						require.NoError(t, test.end(t.Context(), client.fixture.service, browser.User.ID, client.claims(browser.AccessToken)))
					}

					var recorder *httptest.ResponseRecorder
					if kind == "tokens" {
						recorder = client.send(http.MethodPost, passwordSignInURL, passwordSignIn, "")
					} else {
						recorder = client.request(http.MethodPost, passwordSignInURL, passwordSignIn, "")
					}

					requireSessionRevoked(t, recorder)
				})
			}
		})
	}
}

func TestEachSignInRouteReportsThatTheSessionsEnded(t *testing.T) {
	revokeAll := func(client applicationClient, store *interruptedStore, userID func() string) {
		store.interrupt = func() {
			require.NoError(client.t, client.fixture.service.SignOut(client.t.Context(), userID(), "", account.SignOutGlobal))
		}
	}
	t.Run("sign-up", func(t *testing.T) {
		client, store := newInterruptedClient(t, emailOff)
		revokeAll(client, store, func() string { return client.userID(t, aliceEmail) })

		requireSessionRevoked(t, client.request(http.MethodPost, "/signup", passwordSignIn, ""))
	})
	t.Run("email link", func(t *testing.T) {
		client, store := newInterruptedClient(t, emailConfirmationRequired)
		require.Equal(t, http.StatusAccepted, client.request(http.MethodPost, "/signup", passwordSignIn, "").Code)
		sent := client.fixture.mailer.messages()
		linkType, token := linkToken(t, sent[len(sent)-1])
		revokeAll(client, store, func() string { return client.userID(t, aliceEmail) })

		requireSessionRevoked(t, client.request(http.MethodPost, "/verify", `{"type":"`+linkType+`","token":"`+token+`"}`, ""))
	})
	t.Run("anonymous", func(t *testing.T) {
		client, store := newInterruptedClient(t, emailOff)
		revokeAll(client, store, func() string { return client.userID(t, "") })

		requireSessionRevoked(t, client.request(http.MethodPost, "/anonymous", `{}`, ""))
	})
}

func (client applicationClient) userID(t *testing.T, email string) string {
	t.Helper()
	page, err := client.fixture.service.ListUsers(t.Context(), account.UserQuery{EmailContains: email, Limit: 1})
	require.NoError(t, err)
	require.Len(t, page.Users, 1)
	return page.Users[0].ID
}

func TestSignOutsNeverReachAnotherUser(t *testing.T) {
	for _, scope := range []string{"local", "others", "global"} {
		t.Run(scope, func(t *testing.T) {
			client := newApplicationClient(t, emailOff)
			alice := client.signUpAlice()
			bob := client.session(client.request(http.MethodPost, "/signup", `{"email":"bob@example.com","password":"correct horse battery staple"}`, ""))

			recorder := client.request(http.MethodPost, "/logout?scope="+scope, "", alice)

			require.Equal(t, http.StatusNoContent, recorder.Code)
			client.requireOpen(bob, account.AAL1)
		})
	}
}

func TestSigningOutTwiceIsHarmless(t *testing.T) {
	client := newApplicationClient(t, emailOff)
	credential := client.signUpAlice()

	first := client.request(http.MethodPost, "/logout", "", credential)
	second := client.request(http.MethodPost, "/logout", "", credential)

	assert.Equal(t, http.StatusNoContent, first.Code)
	requireInvalidSession(t, second, "session_revoked")
}

func TestABrowserTokenLastsUntilItExpiresAfterASignOut(t *testing.T) {
	client := newApplicationClient(t, emailOff)
	browser := client.signUp()

	signOut := client.send(http.MethodPost, "/logout", "", browser.AccessToken)
	user := client.send(http.MethodGet, "/user", "", browser.AccessToken)
	refresh := client.send(http.MethodPost, "/token?grant_type=refresh_token", `{"refresh_token":"`+browser.RefreshToken+`"}`, "")

	assert.Equal(t, http.StatusNoContent, signOut.Code)
	assert.Equal(t, http.StatusOK, user.Code)
	requireSessionRevoked(t, refresh)
}

type storeWithoutDatabase struct {
	account.Store
}

func (storeWithoutDatabase) FindCredential(context.Context, []byte) (account.CheckedCredential, error) {
	return account.CheckedCredential{}, errors.New("connection refused")
}

func TestACheckWithoutTheDatabaseIsATemporaryFailure(t *testing.T) {
	fixture := newFixtureWith(t, emailOff, func(dependencies *account.Dependencies) {
		dependencies.Store = storeWithoutDatabase{dependencies.Store}
	})
	client := applicationClient{mfaClient: mfaClient{apiClient: newAPIClientFromFixture(t, fixture)}, name: testApplication}

	recorder := client.check(client.signUpAlice())

	assert.Equal(t, http.StatusServiceUnavailable, recorder.Code)
	assert.Equal(t, "session_check_unavailable", decode[errorBody](t, recorder).Error)
	assert.NotContains(t, recorder.Body.String(), "connection refused")
}

type realtimeTokenBody struct {
	Token     string    `json:"token"`
	ExpiresAt time.Time `json:"expires_at"`
}

func (client applicationClient) realtimeToken(credential string) realtimeTokenBody {
	client.t.Helper()
	recorder := client.request(http.MethodPost, "/realtime-token", "", credential)
	require.Equal(client.t, http.StatusOK, recorder.Code, recorder.Body.String())
	require.Equal(client.t, "no-store", recorder.Header().Get("Cache-Control"))
	return decode[realtimeTokenBody](client.t, recorder)
}

func TestARealtimeTokenNamesItsCredentialAndLastsFiveMinutes(t *testing.T) {
	client := newApplicationClient(t, emailOff)
	credential := client.signUpAlice()
	checked := decode[struct {
		Claims map[string]any `json:"claims"`
	}](t, client.check(credential)).Claims

	body := client.realtimeToken(credential)

	parts := strings.Split(body.Token, ".")
	require.Len(t, parts, 3)
	claims := map[string]any{}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	require.NoError(t, err)
	require.NoError(t, json.Unmarshal(payload, &claims))
	expiresAt := client.clock.Now().Add(5 * time.Minute)
	assert.True(t, expiresAt.Equal(body.ExpiresAt))
	assert.InDelta(t, expiresAt.Unix(), claims["exp"], 0)
	assert.Equal(t, []any{"baseveo-realtime"}, claims["aud"])
	for _, name := range []string{"sub", "session_id", "credential_id", "role", "aal", "amr", "iss"} {
		assert.Equal(t, checked[name], claims[name], name)
	}
}

func TestARealtimeTokenIsNotAnAccessToken(t *testing.T) {
	client := newApplicationClient(t, emailOff)

	token := client.realtimeToken(client.signUpAlice()).Token

	_, err := client.fixture.accessTokens.Verify(token)
	require.ErrorIs(t, err, accesstoken.ErrInvalidToken)
	assert.Equal(t, http.StatusUnauthorized, client.send(http.MethodGet, "/user", "", token).Code)
}

func TestARealtimeTokenNeverOutlivesItsSession(t *testing.T) {
	client := newApplicationClient(t, emailOff)
	credential := client.signUpAlice()
	end := client.clock.Now().Add(30 * 24 * time.Hour)
	for range 29 {
		client.clock.Advance(24 * time.Hour)
		client.requireOpen(credential, account.AAL1)
	}
	client.clock.Advance(24*time.Hour - time.Minute)

	assert.True(t, end.Equal(client.realtimeToken(credential).ExpiresAt))
}

// functionToken asks for the token of an edge function, as the gateway does.
func (client applicationClient) functionToken(credential string) string {
	client.t.Helper()
	request := httptest.NewRequestWithContext(client.t.Context(), http.MethodPost, "/internal/sessions/resolve",
		strings.NewReader(`{"credential":"`+credential+`","access_token":true}`))
	request.Header.Set("X-Baseveo-Internal", "gateway")
	request.Header.Set("X-Baseveo-Application", client.name)
	recorder := httptest.NewRecorder()
	client.router.ServeHTTP(recorder, request)
	require.Equal(client.t, http.StatusOK, recorder.Code, recorder.Body.String())
	return decode[struct {
		AccessToken string `json:"access_token"`
	}](client.t, recorder).AccessToken
}

func TestAFunctionActsAsTheUserForFiveMinutesWithoutTheSession(t *testing.T) {
	client := newApplicationClient(t, emailOff)
	credential := client.signUpAlice()

	token := client.functionToken(credential)

	claims, err := client.fixture.accessTokens.Verify(token)
	require.NoError(t, err)
	assert.Empty(t, claims.CredentialID)
	assert.Equal(t, accesstoken.Role, claims.Role)
	assert.True(t, client.clock.Now().Add(5*time.Minute).Equal(claims.ExpiresAt.Time))
	assert.NotContains(t, token, credential)
	assert.Equal(t, http.StatusOK, client.send(http.MethodGet, "/user", "", token).Code)
	client.clock.Advance(5*time.Minute + time.Second)
	assert.Equal(t, http.StatusUnauthorized, client.send(http.MethodGet, "/user", "", token).Code)
}

func TestASessionCheckGivesNoTokenUnlessAsked(t *testing.T) {
	client := newApplicationClient(t, emailOff)

	assert.NotContains(t, client.check(client.signUpAlice()).Body.String(), "access_token")
}

func TestTheTokenOfAFunctionNeverOutlivesTheSession(t *testing.T) {
	client := newApplicationClient(t, emailOff)
	credential := client.signUpAlice()
	end := client.clock.Now().Add(30 * 24 * time.Hour)
	for range 29 {
		client.clock.Advance(24 * time.Hour)
		client.requireOpen(credential, account.AAL1)
	}
	client.clock.Advance(24*time.Hour - time.Minute)

	claims, err := client.fixture.accessTokens.Verify(client.functionToken(credential))

	require.NoError(t, err)
	assert.True(t, end.Equal(claims.ExpiresAt.Time))
}

func TestOnlyAnApplicationWithASessionGetsARealtimeToken(t *testing.T) {
	client := newApplicationClient(t, emailOff)
	browser := client.signUp()

	withoutApplication := client.send(http.MethodPost, "/realtime-token", "", browser.AccessToken)
	withoutSession := client.request(http.MethodPost, "/realtime-token", "", "")

	assert.Equal(t, http.StatusBadRequest, withoutApplication.Code)
	assert.Equal(t, "missing_application_key", decode[detailedError](t, withoutApplication).Reason)
	requireInvalidSession(t, withoutSession, "unknown_session")
}
