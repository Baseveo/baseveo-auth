package account_test

import (
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/baseveo/baseveo-auth/internal/accesstoken"
)

func (client mfaClient) signInAnonymously() sessionBody {
	client.t.Helper()
	recorder := client.send(http.MethodPost, "/anonymous", `{"data":{"cart":"3 items"}}`, "")
	require.Equal(client.t, http.StatusCreated, recorder.Code, recorder.Body.String())
	return decode[sessionBody](client.t, recorder)
}

func TestAnonymousSignInIsOffByDefault(t *testing.T) {
	client := newAPIClient(t)

	recorder := client.send(http.MethodPost, "/anonymous", `{}`, "")

	assert.Equal(t, http.StatusForbidden, recorder.Code)
	assert.Equal(t, "anonymous_sign_in_disabled", decodeDetailedError(t, recorder).Error)
}

func TestAnAnonymousUserHasNoAddress(t *testing.T) {
	client := newMFAClient(t, emailOff)

	session := client.signInAnonymously()

	user := client.currentUser(session.AccessToken)
	assert.Nil(t, user.Email)
	assert.True(t, user.IsAnonymous)
	assert.Equal(t, "anonymous", user.AppMetadata.Provider)
}

func TestTheTokenOfAnAnonymousUserSaysSo(t *testing.T) {
	client := newMFAClient(t, emailOff)

	session := client.signInAnonymously()

	claims := client.claims(session.AccessToken)
	assert.True(t, claims.IsAnonymous)
	assert.Equal(t, "authenticated", claims.Role)
	assert.Equal(t, []accesstoken.Method{{Method: "anonymous", Timestamp: client.clock.Now().Unix()}}, claims.AMR)
}

func TestAnAnonymousUserCanRefreshTheirSession(t *testing.T) {
	client := newMFAClient(t, emailOff)
	session := client.signInAnonymously()

	recorder := client.send(http.MethodPost, "/token?grant_type=refresh_token", `{"refresh_token":"`+session.RefreshToken+`"}`, "")

	assert.Equal(t, http.StatusOK, recorder.Code, recorder.Body.String())
}

func TestAnAnonymousUserCannotChooseAPasswordBeforeAnAddress(t *testing.T) {
	client := newMFAClient(t, emailOff)
	session := client.signInAnonymously()

	recorder := client.send(http.MethodPut, "/user", `{"password":"correct horse battery staple"}`, session.AccessToken)

	assert.Equal(t, http.StatusUnprocessableEntity, recorder.Code)
	assert.Equal(t, "anonymous_user", decodeDetailedError(t, recorder).Error)
}

func TestAnAnonymousUserCannotEnrolASecondFactor(t *testing.T) {
	client := newMFAClient(t, emailOff)
	session := client.signInAnonymously()

	recorder := client.send(http.MethodPost, "/factors", `{"factor_type":"totp"}`, session.AccessToken)

	assert.Equal(t, http.StatusForbidden, recorder.Code)
	assert.Equal(t, "anonymous_user", decodeDetailedError(t, recorder).Error)
}

func TestAnAnonymousUserNeedsEmailToGiveAnAddress(t *testing.T) {
	client := newMFAClient(t, emailOff)
	session := client.signInAnonymously()

	recorder := client.send(http.MethodPut, "/user", `{"email":"alice@example.com"}`, session.AccessToken)

	assert.Equal(t, http.StatusServiceUnavailable, recorder.Code)
	assert.Equal(t, "email_disabled", decodeDetailedError(t, recorder).Error)
}

func TestGivingAnAddressSendsOnlyTheConfirmationLink(t *testing.T) {
	client := newMFAClient(t, emailOn)
	session := client.signInAnonymously()

	recorder := client.send(http.MethodPut, "/user", `{"email":"alice@example.com"}`, session.AccessToken)

	require.Equal(t, http.StatusOK, recorder.Code, recorder.Body.String())
	messages := client.fixture.mailer.messages()
	require.Len(t, messages, 1)
	assert.Equal(t, "alice@example.com", messages[0].To)
}

func TestConfirmingTheAddressConvertsTheAnonymousUser(t *testing.T) {
	client := newMFAClient(t, emailOn)
	session := client.signInAnonymously()
	anonymousID := client.currentUser(session.AccessToken).ID
	change := client.send(http.MethodPut, "/user", `{"email":"alice@example.com"}`, session.AccessToken)
	require.Equal(t, http.StatusOK, change.Code, change.Body.String())
	linkType, token := linkToken(t, client.fixture.mailer.messages()[0])

	recorder := client.send(http.MethodPost, "/verify", `{"type":"`+linkType+`","token":"`+token+`"}`, "")

	require.Equal(t, http.StatusOK, recorder.Code, recorder.Body.String())
	converted := decode[sessionBody](t, recorder)
	user := client.currentUser(converted.AccessToken)
	assert.Equal(t, anonymousID, user.ID)
	assert.Equal(t, "alice@example.com", *user.Email)
	assert.False(t, user.IsAnonymous)
	assert.Equal(t, []string{"anonymous", "email"}, user.AppMetadata.Providers)
	assert.False(t, client.claims(converted.AccessToken).IsAnonymous)
}

func TestAConvertedUserCanChooseAPassword(t *testing.T) {
	client := newMFAClient(t, emailOn)
	session := client.signInAnonymously()
	client.send(http.MethodPut, "/user", `{"email":"alice@example.com"}`, session.AccessToken)
	linkType, token := linkToken(t, client.fixture.mailer.messages()[0])
	converted := decode[sessionBody](t, client.send(http.MethodPost, "/verify", `{"type":"`+linkType+`","token":"`+token+`"}`, ""))

	recorder := client.send(http.MethodPut, "/user", `{"password":"correct horse battery staple"}`, converted.AccessToken)

	assert.Equal(t, http.StatusOK, recorder.Code, recorder.Body.String())
}

func TestAnAdministratorConvertsAnAnonymousUserWithAnAddress(t *testing.T) {
	client := newMFAClient(t, emailOff)
	session := client.signInAnonymously()
	userID := client.currentUser(session.AccessToken).ID

	recorder := client.sendAs("service_role", http.MethodPut, "/admin/users/"+userID, `{"email":"alice@example.com"}`)

	require.Equal(t, http.StatusOK, recorder.Code, recorder.Body.String())
	user := decode[userWithFactorsBody](t, recorder)
	assert.Equal(t, "alice@example.com", *user.Email)
	assert.False(t, user.IsAnonymous)
}

func TestAnAdministratorCannotGiveAnAnonymousUserAPasswordAlone(t *testing.T) {
	client := newMFAClient(t, emailOff)
	session := client.signInAnonymously()
	userID := client.currentUser(session.AccessToken).ID

	recorder := client.sendAs("service_role", http.MethodPut, "/admin/users/"+userID, `{"password":"correct horse battery staple"}`)

	assert.Equal(t, http.StatusUnprocessableEntity, recorder.Code)
	assert.Equal(t, "anonymous_user", decodeDetailedError(t, recorder).Error)
}

func TestAdministratorsCanListOnlyAnonymousUsers(t *testing.T) {
	client := newMFAClient(t, emailOff)
	client.signUp()
	anonymous := client.signInAnonymously()

	recorder := client.sendAs("service_role", http.MethodGet, "/admin/users?anonymous=true", "")

	require.Equal(t, http.StatusOK, recorder.Code, recorder.Body.String())
	page := decode[struct {
		Users []userWithFactorsBody `json:"users"`
		Total int                   `json:"total"`
	}](t, recorder)
	assert.Equal(t, 1, page.Total)
	assert.Equal(t, client.currentUser(anonymous.AccessToken).ID, page.Users[0].ID)
}

func TestTheAnonymousFilterMustBeABoolean(t *testing.T) {
	client := newMFAClient(t, emailOff)

	recorder := client.sendAs("service_role", http.MethodGet, "/admin/users?anonymous=maybe", "")

	assert.Equal(t, http.StatusBadRequest, recorder.Code)
	assert.Equal(t, detailedError{
		Error: "invalid_request", Reason: "invalid_boolean", Message: "anonymous must be true or false",
		Parameter: "anonymous", Expected: []string{"true", "false"},
	}, decodeDetailedError(t, recorder))
}
