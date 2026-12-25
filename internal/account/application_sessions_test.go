package account_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/baseveo/baseveo-auth/internal/account"
)

const (
	testApplication   = "web"
	passwordSignIn    = `{"email":"alice@example.com","password":"correct horse battery staple"}`
	passwordSignInURL = "/token?grant_type=password" //nolint:gosec // a route, not a credential
)

// applicationClient stands for an application's server behind the gateway.
type applicationClient struct {
	mfaClient
	name string
}

func newApplicationClient(t *testing.T, mode emailMode) applicationClient {
	t.Helper()
	return applicationClient{mfaClient: newMFAClient(t, mode), name: testApplication}
}

type applicationSessionBody struct {
	User struct {
		ID string `json:"id"`
	} `json:"user"`
	Session struct {
		Credential string    `json:"credential"`
		ExpiresAt  time.Time `json:"expires_at"`
	} `json:"session"`
}

// check asks auth about a credential, as the gateway does.
func (client applicationClient) check(credential string) *httptest.ResponseRecorder {
	client.t.Helper()
	request := httptest.NewRequestWithContext(client.t.Context(), http.MethodPost, "/internal/sessions/resolve",
		strings.NewReader(`{"credential":"`+credential+`"}`))
	request.Header.Set("X-Baseveo-Internal", "gateway")
	request.Header.Set("X-Baseveo-Application", client.name)
	recorder := httptest.NewRecorder()
	client.router.ServeHTTP(recorder, request)
	return recorder
}

// request sends a request of the application. Like the gateway, it checks the credential, if any,
// then forwards its claims instead of it.
func (client applicationClient) request(method, target, body, credential string) *httptest.ResponseRecorder {
	client.t.Helper()
	request := httptest.NewRequestWithContext(client.t.Context(), method, target, strings.NewReader(body))
	request.Header.Set("X-Baseveo-Application", client.name)
	if credential != "" {
		checked := client.check(credential)
		if checked.Code != http.StatusOK {
			return checked
		}
		request.Header.Set("X-Baseveo-Claims", string(decode[struct {
			Claims json.RawMessage `json:"claims"`
		}](client.t, checked).Claims))
	}
	recorder := httptest.NewRecorder()
	client.router.ServeHTTP(recorder, request)
	return recorder
}

// session reads the credential of an answer, which must hold no token.
func (client applicationClient) session(recorder *httptest.ResponseRecorder) string {
	client.t.Helper()
	require.Contains(client.t, []int{http.StatusOK, http.StatusCreated}, recorder.Code, recorder.Body.String())
	require.NotContains(client.t, recorder.Body.String(), "token")
	require.Equal(client.t, "no-store", recorder.Header().Get("Cache-Control"))
	credential := decode[applicationSessionBody](client.t, recorder).Session.Credential
	require.Regexp(client.t, `^bvs_[A-Za-z0-9_-]{43}$`, credential)
	return credential
}

func (client applicationClient) signUpAlice() string {
	client.t.Helper()
	return client.session(client.request(http.MethodPost, "/signup", passwordSignIn, ""))
}

func (client applicationClient) signInAlice() string {
	client.t.Helper()
	return client.session(client.request(http.MethodPost, passwordSignInURL, passwordSignIn, ""))
}

func (client applicationClient) requireOpen(credential, aal string) {
	client.t.Helper()
	recorder := client.check(credential)
	require.Equal(client.t, http.StatusOK, recorder.Code, recorder.Body.String())
	body := decode[struct {
		Claims struct {
			AAL string `json:"aal"`
		} `json:"claims"`
	}](client.t, recorder)
	require.Equal(client.t, aal, body.Claims.AAL)
}

func (client applicationClient) requireRefused(credential, reason string) {
	client.t.Helper()
	requireInvalidSession(client.t, client.check(credential), reason)
}

func requireInvalidSession(t *testing.T, recorder *httptest.ResponseRecorder, reason string) {
	t.Helper()
	require.Equal(t, http.StatusUnauthorized, recorder.Code, recorder.Body.String())
	body := decode[detailedError](t, recorder)
	require.Equal(t, "invalid_session", body.Error)
	require.Equal(t, reason, body.Reason)
}

// enrolFactor adds a factor from the session and returns what its codes need.
func (client applicationClient) enrolFactor(credential string) enrolmentBody {
	client.t.Helper()
	recorder := client.request(http.MethodPost, "/factors", `{"factor_type":"totp"}`, credential)
	require.Equal(client.t, http.StatusOK, recorder.Code, recorder.Body.String())
	return decode[enrolmentBody](client.t, recorder)
}

// verifyFactor uses a fresh code in the session and returns the answer.
func (client applicationClient) verifyFactor(credential string, enrolment enrolmentBody) *httptest.ResponseRecorder {
	client.t.Helper()
	client.clock.Advance(time.Minute)
	opened := client.request(http.MethodPost, "/factors/"+enrolment.ID+"/challenge", "", credential)
	require.Equal(client.t, http.StatusOK, opened.Code, opened.Body.String())
	return client.request(http.MethodPost, "/factors/"+enrolment.ID+"/verify",
		`{"challenge_id":"`+decode[challengeBody](client.t, opened).ID+`","code":"`+client.codeAt(enrolment, 0)+`"}`, credential)
}

func TestAnApplicationSignsInWithoutAnyToken(t *testing.T) {
	client := newApplicationClient(t, emailOff)
	client.signUpAlice()

	recorder := client.request(http.MethodPost, passwordSignInURL, passwordSignIn, "")

	credential := client.session(recorder)
	assert.Equal(t, client.clock.Now().Add(30*24*time.Hour), decode[applicationSessionBody](t, recorder).Session.ExpiresAt)
	user := client.request(http.MethodGet, "/user", "", credential)
	require.Equal(t, http.StatusOK, user.Code, user.Body.String())
	assert.Contains(t, user.Body.String(), "alice@example.com")
}

func TestACheckGivesTheClaimsOfAnAccessToken(t *testing.T) {
	client := newApplicationClient(t, emailOff)
	token := client.signUp().AccessToken
	expected := client.claims(token)

	recorder := client.check(client.signInAlice())

	claims := decode[struct {
		Claims map[string]any `json:"claims"`
	}](t, recorder).Claims
	encoded, err := json.Marshal(expected)
	require.NoError(t, err)
	var tokenClaims map[string]any
	require.NoError(t, json.Unmarshal(encoded, &tokenClaims))
	assert.NotEmpty(t, claims["credential_id"])
	delete(claims, "credential_id")
	assert.NotEqual(t, tokenClaims["session_id"], claims["session_id"])
	for _, name := range []string{"session_id", "iat", "exp"} {
		assert.NotEmpty(t, claims[name], name)
		delete(claims, name)
		delete(tokenClaims, name)
	}
	assert.Equal(t, tokenClaims, claims)
}

func TestOtherSignInsGiveAnApplicationACredential(t *testing.T) {
	t.Run("email link", func(t *testing.T) {
		client := newApplicationClient(t, emailConfirmationRequired)
		signUp := client.request(http.MethodPost, "/signup", passwordSignIn, "")
		require.Equal(t, http.StatusAccepted, signUp.Code)
		sent := client.fixture.mailer.messages()
		linkType, token := linkToken(t, sent[len(sent)-1])

		credential := client.session(client.request(http.MethodPost, "/verify", `{"type":"`+linkType+`","token":"`+token+`"}`, ""))

		client.requireOpen(credential, account.AAL1)
	})
	t.Run("OAuth", func(t *testing.T) {
		fixture, _ := newFixtureWithOAuth(t)
		client := applicationClient{mfaClient: mfaClient{apiClient: newAPIClientFromFixture(t, fixture)}, name: testApplication}
		code := finishOAuth(t, fixture)

		credential := client.session(client.request(http.MethodPost, "/token?grant_type=pkce",
			`{"auth_code":"`+code+`","code_verifier":"`+testCodeVerifier+`"}`, ""))

		client.requireOpen(credential, account.AAL1)
	})
	t.Run("anonymous", func(t *testing.T) {
		fixture := newFixtureWith(t, emailOff, func(dependencies *account.Dependencies) { dependencies.AnonymousSignInEnabled = true })
		client := applicationClient{mfaClient: mfaClient{apiClient: newAPIClientFromFixture(t, fixture)}, name: testApplication}

		credential := client.session(client.request(http.MethodPost, "/anonymous", `{}`, ""))

		client.requireOpen(credential, account.AAL1)
	})
}

func TestAnApplicationCannotRefreshTokens(t *testing.T) {
	client := newApplicationClient(t, emailOff)
	refreshToken := client.signUp().RefreshToken

	recorder := client.request(http.MethodPost, "/token?grant_type=refresh_token", `{"refresh_token":"`+refreshToken+`"}`, "")

	assert.Equal(t, http.StatusBadRequest, recorder.Code)
	body := decode[detailedError](t, recorder)
	assert.Equal(t, "unsupported_grant_type", body.Error)
	assert.Equal(t, []string{"password", "pkce"}, body.Expected)
}

func TestUnusableCredentialsAreUnknown(t *testing.T) {
	client := newApplicationClient(t, emailOff)
	credential := client.signUpAlice()
	otherApplication := client
	otherApplication.name = "admin"
	noApplication := client
	noApplication.name = ""

	digest := sha256.Sum256([]byte(credential))
	stolenHash := "bvs_" + base64.RawURLEncoding.EncodeToString(digest[:])

	for _, value := range []string{"", "bvs_", stolenHash, strings.TrimPrefix(credential, "bvs_"), credential + "A", "bvs_" + strings.Repeat("A", 43), "bvs_" + strings.Repeat("!", 43)} {
		client.requireRefused(value, "unknown_session")
	}
	otherApplication.requireRefused(credential, "unknown_session")
	noApplication.requireRefused(credential, "unknown_session")
	client.requireOpen(credential, account.AAL1)
}

func TestTheCheckIsHiddenFromForwardedRequests(t *testing.T) {
	client := newApplicationClient(t, emailOff)
	credential := client.signUpAlice()

	recorder := client.request(http.MethodPost, "/internal/sessions/resolve", `{"credential":"`+credential+`"}`, "")

	assert.Equal(t, http.StatusNotFound, recorder.Code)
	assert.Equal(t, "not_found", decode[detailedError](t, recorder).Error)
}

func TestAnApplicationSessionEndsAtItsLimits(t *testing.T) {
	t.Run("inactivity", func(t *testing.T) {
		client := newApplicationClient(t, emailOff)
		credential := client.signUpAlice()

		client.clock.Advance(7*24*time.Hour - time.Second)
		client.requireOpen(credential, account.AAL1)
		client.clock.Advance(7*24*time.Hour - time.Second)
		client.requireOpen(credential, account.AAL1)
		client.clock.Advance(7 * 24 * time.Hour)
		client.requireRefused(credential, "session_expired")
	})
	t.Run("lifetime, however active", func(t *testing.T) {
		client := newApplicationClient(t, emailOff)
		credential := client.signUpAlice()

		for range 29 {
			client.clock.Advance(24 * time.Hour)
			client.requireOpen(credential, account.AAL1)
		}
		client.clock.Advance(24*time.Hour - time.Second)
		client.requireOpen(credential, account.AAL1)
		client.clock.Advance(time.Second)
		client.requireRefused(credential, "session_expired")
	})
}

func TestASecondFactorGivesANewCredentialThatReplacesTheOldOneOnceUsed(t *testing.T) {
	client := newApplicationClient(t, emailOff)
	old := client.signUpAlice()
	enrolment := client.enrolFactor(old)

	elevated := client.session(client.verifyFactor(old, enrolment))

	client.requireOpen(old, account.AAL1)
	client.requireOpen(elevated, account.AAL2)
	client.requireRefused(old, "session_replaced")
	client.requireOpen(elevated, account.AAL2)
}

func TestALostSecondFactorAnswerIsRecoveredWithAnotherCode(t *testing.T) {
	client := newApplicationClient(t, emailOff)
	old := client.signUpAlice()
	enrolment := client.enrolFactor(old)
	lost := client.session(client.verifyFactor(old, enrolment))

	received := client.session(client.verifyFactor(old, enrolment))

	client.requireRefused(lost, "session_replaced")
	client.requireOpen(received, account.AAL2)
	client.requireRefused(old, "session_replaced")
}

func TestTheOldCredentialDoesNotGainTheFreshProof(t *testing.T) {
	client := newApplicationClient(t, emailOff)
	old := client.signUpAlice()
	enrolment := client.enrolFactor(old)
	elevated := client.session(client.verifyFactor(old, enrolment))
	body := `{"password":"` + newPassword + `"}`

	withOld := client.request(http.MethodPut, "/user", body, old)
	withElevated := client.request(http.MethodPut, "/user", body, elevated)

	assert.Equal(t, http.StatusForbidden, withOld.Code, withOld.Body.String())
	assert.Equal(t, "insufficient_aal", decode[errorBody](t, withOld).Error)
	client.requireOpen(client.session(withElevated), account.AAL2)
}

func TestAPasswordChangeReplacesTheCredentialAtOnce(t *testing.T) {
	client := newApplicationClient(t, emailOff)
	otherDevice := client.signUpAlice()
	old := client.signInAlice()

	changed := client.session(client.request(http.MethodPut, "/user", `{"password":"`+newPassword+`",`+currentPasswordJSON+`}`, old))

	client.requireRefused(old, "session_replaced")
	client.requireRefused(otherDevice, "session_revoked")
	client.requireOpen(changed, account.AAL1)
}

func TestAnUpdateWithoutAPasswordKeepsTheCredential(t *testing.T) {
	client := newApplicationClient(t, emailOff)
	credential := client.signUpAlice()

	recorder := client.request(http.MethodPut, "/user", `{"data":{"theme":"dark"}}`, credential)

	require.Equal(t, http.StatusOK, recorder.Code)
	assert.NotContains(t, recorder.Body.String(), "credential")
	client.requireOpen(credential, account.AAL1)
}

func TestSignOutsAndAccountChangesEndApplicationSessions(t *testing.T) {
	tests := []struct {
		name                    string
		end                     func(client applicationClient, credential, userID string) error
		currentEnds, otherEnds  bool
		browserSessionAlsoEnded bool
	}{
		{name: "local", currentEnds: true, end: func(client applicationClient, credential, _ string) error {
			client.request(http.MethodPost, "/logout", "", credential)
			return nil
		}},
		{name: "others", otherEnds: true, browserSessionAlsoEnded: true, end: func(client applicationClient, credential, _ string) error {
			client.request(http.MethodPost, "/logout?scope=others", "", credential)
			return nil
		}},
		{name: "global", currentEnds: true, otherEnds: true, browserSessionAlsoEnded: true, end: func(client applicationClient, credential, _ string) error {
			client.request(http.MethodPost, "/logout?scope=global", "", credential)
			return nil
		}},
		{name: "ban", currentEnds: true, otherEnds: true, browserSessionAlsoEnded: true, end: func(client applicationClient, _, userID string) error {
			ban := time.Hour
			_, err := client.fixture.service.UpdateUserAsAdmin(client.t.Context(), userID, account.AdminUpdate{Ban: &ban})
			return err
		}},
		{name: "soft deletion", currentEnds: true, otherEnds: true, browserSessionAlsoEnded: true, end: func(client applicationClient, _, userID string) error {
			return client.fixture.service.DeleteUser(client.t.Context(), userID, true)
		}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			client := newApplicationClient(t, emailOff)
			browser := client.signUp()
			current, other := client.signInAlice(), client.signInAlice()

			require.NoError(t, test.end(client, current, browser.User.ID))

			for credential, ended := range map[string]bool{current: test.currentEnds, other: test.otherEnds} {
				if ended {
					client.requireRefused(credential, "session_revoked")
				} else {
					client.requireOpen(credential, account.AAL1)
				}
			}
			_, err := client.fixture.service.Refresh(t.Context(), browser.RefreshToken)
			if test.browserSessionAlsoEnded {
				require.ErrorIs(t, err, account.ErrInvalidRefreshToken)
			} else {
				require.NoError(t, err)
			}
		})
	}
}

func TestAnApplicationRequestWithoutItsOwnSessionIsRefused(t *testing.T) {
	client := newApplicationClient(t, emailOff)
	browser := client.signUp()
	browserClaims, err := json.Marshal(client.claims(browser.AccessToken))
	require.NoError(t, err)

	for name, claims := range map[string]string{"no session": "", "browser session": string(browserClaims), "not JSON": "{"} {
		t.Run(name, func(t *testing.T) {
			request := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/user", nil)
			request.Header.Set("X-Baseveo-Application", testApplication)
			request.Header.Set("X-Baseveo-Claims", claims)
			request.Header.Set("Authorization", "Bearer "+browser.AccessToken)
			recorder := httptest.NewRecorder()

			client.router.ServeHTTP(recorder, request)

			requireInvalidSession(t, recorder, "unknown_session")
		})
	}
}

func TestASessionThatEndsAfterItsCheckIsReportedAsEnded(t *testing.T) {
	client := newApplicationClient(t, emailOff)
	credential := client.signUpAlice()
	checked := client.check(credential)
	require.Equal(t, http.StatusNoContent, client.request(http.MethodPost, "/logout", "", credential).Code)
	request := httptest.NewRequestWithContext(t.Context(), http.MethodPut, "/user", strings.NewReader(`{"password":"`+newPassword+`",`+currentPasswordJSON+`}`))
	request.Header.Set("X-Baseveo-Application", testApplication)
	request.Header.Set("X-Baseveo-Claims", string(decode[struct {
		Claims json.RawMessage `json:"claims"`
	}](t, checked).Claims))
	recorder := httptest.NewRecorder()

	client.router.ServeHTTP(recorder, request)

	requireInvalidSession(t, recorder, "session_revoked")
	assert.NotEmpty(t, client.signInAlice(), "the password must not have changed")
}

func TestClaimsOfACredentialDoNotReachABrowserRoute(t *testing.T) {
	client := newApplicationClient(t, emailOff)
	checked := client.check(client.signUpAlice())
	request := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/user", nil)
	request.Header.Set("X-Baseveo-Claims", string(decode[struct {
		Claims json.RawMessage `json:"claims"`
	}](t, checked).Claims))
	recorder := httptest.NewRecorder()

	client.router.ServeHTTP(recorder, request)

	assert.Equal(t, http.StatusUnauthorized, recorder.Code)
	assert.Equal(t, "missing_token", decode[detailedError](t, recorder).Reason)
}

// storeWithoutLastUse fails to write the last use of a session.
type storeWithoutLastUse struct {
	account.Store
}

func (storeWithoutLastUse) RecordSessionUse(context.Context, string, time.Time, time.Time) error {
	return errors.New("the disk is full")
}

func TestACheckSucceedsAndLogsNoSecretWhenTheLastUseCannotBeWritten(t *testing.T) {
	var logs bytes.Buffer
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, nil)))
	t.Cleanup(func() { slog.SetDefault(previous) })
	fixture := newFixtureWith(t, emailOff, func(dependencies *account.Dependencies) {
		dependencies.Store = storeWithoutLastUse{dependencies.Store}
	})
	client := applicationClient{mfaClient: mfaClient{apiClient: newAPIClientFromFixture(t, fixture)}, name: testApplication}
	credential := client.signUpAlice()
	client.clock.Advance(account.SessionActivityInterval)

	client.requireOpen(credential, account.AAL1)

	digest := sha256.Sum256([]byte(credential))
	assert.Contains(t, logs.String(), "the disk is full")
	assert.NotContains(t, logs.String(), strings.TrimPrefix(credential, "bvs_"))
	assert.NotContains(t, logs.String(), hex.EncodeToString(digest[:]))
}

type currentSessionBody struct {
	User struct {
		Email string `json:"email"`
	} `json:"user"`
	Session struct {
		AAL string `json:"aal"`
		AMR []struct {
			Method string `json:"method"`
		} `json:"amr"`
	} `json:"session"`
}

func TestAnApplicationReadsHowItsUserSignedIn(t *testing.T) {
	client := newApplicationClient(t, emailOff)
	credential := client.signUpAlice()
	elevated := client.session(client.verifyFactor(credential, client.enrolFactor(credential)))

	before := client.request(http.MethodGet, "/session", "", credential)
	after := client.request(http.MethodGet, "/session", "", elevated)

	require.Equal(t, http.StatusOK, before.Code, before.Body.String())
	assert.Equal(t, "no-store", before.Header().Get("Cache-Control"))
	assert.NotContains(t, before.Body.String(), credential)
	assert.Equal(t, account.AAL1, decode[currentSessionBody](t, before).Session.AAL)
	require.Equal(t, http.StatusOK, after.Code, after.Body.String())
	body := decode[currentSessionBody](t, after)
	assert.Equal(t, "alice@example.com", body.User.Email)
	assert.Equal(t, account.AAL2, body.Session.AAL)
	assert.Len(t, body.Session.AMR, 2)
}

func TestOnlyAnApplicationWithASessionReadsIt(t *testing.T) {
	client := newApplicationClient(t, emailOff)
	browser := client.signUp()

	withoutApplication := client.send(http.MethodGet, "/session", "", browser.AccessToken)
	withoutSession := client.request(http.MethodGet, "/session", "", "")

	assert.Equal(t, http.StatusBadRequest, withoutApplication.Code)
	assert.Equal(t, "missing_application_key", decode[detailedError](t, withoutApplication).Reason)
	requireInvalidSession(t, withoutSession, "unknown_session")
}
