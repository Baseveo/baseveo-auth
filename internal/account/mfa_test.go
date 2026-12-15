package account_test

import (
	"bytes"
	"encoding/base32"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/baseveo/baseveo-auth/internal/accesstoken"
	"github.com/baseveo/baseveo-auth/internal/account"
	"github.com/baseveo/baseveo-auth/internal/encryption"
	"github.com/baseveo/baseveo-auth/internal/totp"
)

// mfaClient is an API client whose service has second factors and anonymous sign-in on.
type mfaClient struct {
	apiClient
}

func newMFAClient(t *testing.T, mode emailMode) mfaClient {
	t.Helper()
	key, err := encryption.ParseKey(base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{3}, encryption.KeyBytes)))
	require.NoError(t, err)
	return mfaClient{newAPIClientFromFixture(t, newFixtureWith(t, mode, func(dependencies *account.Dependencies) {
		dependencies.FactorKey = key
		dependencies.AnonymousSignInEnabled = true
	}))}
}

type enrolmentBody struct {
	ID           string `json:"id"`
	FactorType   string `json:"factor_type"`
	FriendlyName string `json:"friendly_name"`
	TOTP         struct {
		Secret string `json:"secret"`
		URI    string `json:"uri"`
		QRCode string `json:"qr_code"`
	} `json:"totp"`
}

type challengeBody struct {
	ID        string `json:"id"`
	ExpiresAt int64  `json:"expires_at"`
}

type factorBody struct {
	ID           string `json:"id"`
	FriendlyName string `json:"friendly_name"`
	FactorType   string `json:"factor_type"`
	Status       string `json:"status"`
}

type userWithFactorsBody struct {
	ID          string       `json:"id"`
	Email       *string      `json:"email"`
	IsAnonymous bool         `json:"is_anonymous"`
	Factors     []factorBody `json:"factors"`
	AppMetadata struct {
		Provider  string   `json:"provider"`
		Providers []string `json:"providers"`
	} `json:"app_metadata"`
}

func (client mfaClient) enrol(accessToken, friendlyName string) enrolmentBody {
	client.t.Helper()
	recorder := client.send(http.MethodPost, "/factors", `{"factor_type":"totp","friendly_name":"`+friendlyName+`"}`, accessToken)
	require.Equal(client.t, http.StatusOK, recorder.Code, recorder.Body.String())
	return decode[enrolmentBody](client.t, recorder)
}

func (client mfaClient) challenge(accessToken, factorID string) challengeBody {
	client.t.Helper()
	recorder := client.send(http.MethodPost, "/factors/"+factorID+"/challenge", "", accessToken)
	require.Equal(client.t, http.StatusOK, recorder.Code, recorder.Body.String())
	return decode[challengeBody](client.t, recorder)
}

func (client mfaClient) verify(accessToken, factorID, challengeID, code string) *httptest.ResponseRecorder {
	client.t.Helper()
	return client.send(http.MethodPost, "/factors/"+factorID+"/verify", `{"challenge_id":"`+challengeID+`","code":"`+code+`"}`, accessToken)
}

// codeAt is what the authenticator app shows for the enrolled factor at the client's clock.
func (client mfaClient) codeAt(enrolment enrolmentBody, offset time.Duration) string {
	client.t.Helper()
	secret, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(enrolment.TOTP.Secret)
	require.NoError(client.t, err)
	return totp.Code(secret, totp.Step(client.clock.Now().Add(offset)))
}

// verifiedSession enrols a factor for a new user and verifies it, returning the factor and the
// aal2 session.
func (client mfaClient) verifiedSession() (enrolmentBody, sessionBody) {
	client.t.Helper()
	session := client.signUp()
	enrolment := client.enrol(session.AccessToken, "Phone")
	challenge := client.challenge(session.AccessToken, enrolment.ID)
	recorder := client.verify(session.AccessToken, enrolment.ID, challenge.ID, client.codeAt(enrolment, 0))
	require.Equal(client.t, http.StatusOK, recorder.Code, recorder.Body.String())
	return enrolment, decode[sessionBody](client.t, recorder)
}

func (client mfaClient) claims(accessToken string) accesstoken.Claims {
	client.t.Helper()
	claims, err := client.fixture.accessTokens.Verify(accessToken)
	require.NoError(client.t, err)
	return claims
}

func (client mfaClient) currentUser(accessToken string) userWithFactorsBody {
	client.t.Helper()
	recorder := client.send(http.MethodGet, "/user", "", accessToken)
	require.Equal(client.t, http.StatusOK, recorder.Code, recorder.Body.String())
	return decode[userWithFactorsBody](client.t, recorder)
}

func TestEnrolmentGivesTheSecretAsTextURIAndQRCode(t *testing.T) {
	client := newMFAClient(t, emailOff)
	session := client.signUp()

	enrolment := client.enrol(session.AccessToken, "Phone")

	assert.Equal(t, "totp", enrolment.FactorType)
	assert.Equal(t, "Phone", enrolment.FriendlyName)
	assert.Len(t, enrolment.TOTP.Secret, 32)
	assert.Contains(t, enrolment.TOTP.URI, "otpauth://totp/Baseveo:alice@example.com?")
	assert.Contains(t, enrolment.TOTP.QRCode, "data:image/svg+xml;base64,")
}

func TestAnEnrolledFactorStaysUnverifiedUntilItsFirstCode(t *testing.T) {
	client := newMFAClient(t, emailOff)
	session := client.signUp()
	enrolment := client.enrol(session.AccessToken, "Phone")

	user := client.currentUser(session.AccessToken)

	assert.Equal(t, []factorBody{{ID: enrolment.ID, FriendlyName: "Phone", FactorType: "totp", Status: "unverified"}}, user.Factors)
}

func TestTheFirstRightCodeVerifiesTheFactor(t *testing.T) {
	client := newMFAClient(t, emailOff)

	enrolment, session := client.verifiedSession()

	assert.Equal(t, []factorBody{{ID: enrolment.ID, FriendlyName: "Phone", FactorType: "totp", Status: "verified"}}, client.currentUser(session.AccessToken).Factors)
}

func TestASignInGivesAnAAL1SessionWithItsMethod(t *testing.T) {
	client := newMFAClient(t, emailOff)

	session := client.signUp()

	assert.Equal(t, account.AAL1, client.claims(session.AccessToken).AAL)
	assert.Equal(t, []accesstoken.Method{{Method: "password", Timestamp: client.clock.Now().Unix()}}, client.claims(session.AccessToken).AMR)
}

func TestARightCodeRaisesTheSessionToAAL2(t *testing.T) {
	client := newMFAClient(t, emailOff)

	_, session := client.verifiedSession()

	assert.Equal(t, account.AAL2, client.claims(session.AccessToken).AAL)
	assert.Equal(t, []accesstoken.Method{
		{Method: "password", Timestamp: client.clock.Now().Unix()}, {Method: "totp", Timestamp: client.clock.Now().Unix()},
	}, client.claims(session.AccessToken).AMR)
}

func TestRefreshingAnAAL2SessionKeepsItsLevel(t *testing.T) {
	client := newMFAClient(t, emailOff)
	_, session := client.verifiedSession()

	recorder := client.send(http.MethodPost, "/token?grant_type=refresh_token", `{"refresh_token":"`+session.RefreshToken+`"}`, "")

	require.Equal(t, http.StatusOK, recorder.Code, recorder.Body.String())
	assert.Equal(t, account.AAL2, client.claims(decode[sessionBody](t, recorder).AccessToken).AAL)
}

func TestTheCodeOfThePreviousPeriodIsAccepted(t *testing.T) {
	client := newMFAClient(t, emailOff)
	session := client.signUp()
	enrolment := client.enrol(session.AccessToken, "Phone")
	challenge := client.challenge(session.AccessToken, enrolment.ID)

	recorder := client.verify(session.AccessToken, enrolment.ID, challenge.ID, client.codeAt(enrolment, -totp.Period))

	assert.Equal(t, http.StatusOK, recorder.Code, recorder.Body.String())
}

func TestAnAcceptedCodeCannotBeReplayed(t *testing.T) {
	client := newMFAClient(t, emailOff)
	enrolment, session := client.verifiedSession()
	challenge := client.challenge(session.AccessToken, enrolment.ID)

	recorder := client.verify(session.AccessToken, enrolment.ID, challenge.ID, client.codeAt(enrolment, 0))

	assert.Equal(t, http.StatusBadRequest, recorder.Code)
	assert.Equal(t, detailedError{
		Error: "mfa_verification_failed", Reason: "invalid_code", Message: "wrong or already used code", Parameter: "code",
	}, decodeDetailedError(t, recorder))
}

func TestAChallengeWorksOnce(t *testing.T) {
	client := newMFAClient(t, emailOff)
	session := client.signUp()
	enrolment := client.enrol(session.AccessToken, "Phone")
	challenge := client.challenge(session.AccessToken, enrolment.ID)
	first := client.verify(session.AccessToken, enrolment.ID, challenge.ID, client.codeAt(enrolment, 0))
	require.Equal(t, http.StatusOK, first.Code, first.Body.String())

	second := client.verify(session.AccessToken, enrolment.ID, challenge.ID, client.codeAt(enrolment, totp.Period))

	assert.Equal(t, "challenge_used", decodeDetailedError(t, second).Reason)
}

func TestAChallengeExpiresAfterFiveMinutes(t *testing.T) {
	client := newMFAClient(t, emailOff)
	session := client.signUp()
	enrolment := client.enrol(session.AccessToken, "Phone")
	challenge := client.challenge(session.AccessToken, enrolment.ID)
	client.clock.Advance(5 * time.Minute)

	recorder := client.verify(session.AccessToken, enrolment.ID, challenge.ID, client.codeAt(enrolment, 0))

	assert.Equal(t, "challenge_expired", decodeDetailedError(t, recorder).Reason)
}

func TestAChallengeStopsAfterFiveWrongCodes(t *testing.T) {
	client := newMFAClient(t, emailOff)
	session := client.signUp()
	enrolment := client.enrol(session.AccessToken, "Phone")
	challenge := client.challenge(session.AccessToken, enrolment.ID)
	for range 5 {
		client.verify(session.AccessToken, enrolment.ID, challenge.ID, "000000")
	}

	recorder := client.verify(session.AccessToken, enrolment.ID, challenge.ID, client.codeAt(enrolment, 0))

	assert.Equal(t, "too_many_attempts", decodeDetailedError(t, recorder).Reason)
}

func TestAChallengeBelongsToTheSessionThatOpenedIt(t *testing.T) {
	client := newMFAClient(t, emailOff)
	session := client.signUp()
	enrolment := client.enrol(session.AccessToken, "Phone")
	challenge := client.challenge(session.AccessToken, enrolment.ID)
	other := client.send(http.MethodPost, "/token?grant_type=password", `{"email":"alice@example.com","password":"correct horse battery staple"}`, "")
	require.Equal(t, http.StatusOK, other.Code, other.Body.String())

	recorder := client.verify(decode[sessionBody](t, other).AccessToken, enrolment.ID, challenge.ID, client.codeAt(enrolment, 0))

	assert.Equal(t, "unknown_challenge", decodeDetailedError(t, recorder).Reason)
}

func TestAnotherUsersFactorIsNotFound(t *testing.T) {
	client := newMFAClient(t, emailOff)
	enrolment, _ := client.verifiedSession()
	bob := client.send(http.MethodPost, "/signup", `{"email":"bob@example.com","password":"correct horse battery staple"}`, "")
	require.Equal(t, http.StatusCreated, bob.Code, bob.Body.String())

	recorder := client.send(http.MethodPost, "/factors/"+enrolment.ID+"/challenge", "", decode[sessionBody](t, bob).AccessToken)

	assert.Equal(t, http.StatusNotFound, recorder.Code)
	assert.Equal(t, "factor_not_found", decodeDetailedError(t, recorder).Error)
}

func TestWithAVerifiedFactorAnAAL1SessionCannotChangeThePassword(t *testing.T) {
	client := newMFAClient(t, emailOff)
	client.verifiedSession()
	signIn := client.send(http.MethodPost, "/token?grant_type=password", `{"email":"alice@example.com","password":"correct horse battery staple"}`, "")
	require.Equal(t, http.StatusOK, signIn.Code, signIn.Body.String())

	recorder := client.send(http.MethodPut, "/user", `{"password":"another long passphrase here"}`, decode[sessionBody](t, signIn).AccessToken)

	assert.Equal(t, http.StatusForbidden, recorder.Code)
	assert.Equal(t, "insufficient_aal", decodeDetailedError(t, recorder).Error)
}

func TestWithAVerifiedFactorAnAAL1SessionCannotRemoveIt(t *testing.T) {
	client := newMFAClient(t, emailOff)
	enrolment, _ := client.verifiedSession()
	signIn := client.send(http.MethodPost, "/token?grant_type=password", `{"email":"alice@example.com","password":"correct horse battery staple"}`, "")
	require.Equal(t, http.StatusOK, signIn.Code, signIn.Body.String())

	recorder := client.send(http.MethodDelete, "/factors/"+enrolment.ID, "", decode[sessionBody](t, signIn).AccessToken)

	assert.Equal(t, http.StatusForbidden, recorder.Code)
	assert.Equal(t, "insufficient_aal", decodeDetailedError(t, recorder).Error)
}

func TestWithAVerifiedFactorAnAAL1SessionCannotAddAnother(t *testing.T) {
	client := newMFAClient(t, emailOff)
	client.verifiedSession()
	signIn := client.send(http.MethodPost, "/token?grant_type=password", `{"email":"alice@example.com","password":"correct horse battery staple"}`, "")
	require.Equal(t, http.StatusOK, signIn.Code, signIn.Body.String())

	recorder := client.send(http.MethodPost, "/factors", `{"factor_type":"totp"}`, decode[sessionBody](t, signIn).AccessToken)

	assert.Equal(t, http.StatusForbidden, recorder.Code)
}

func TestAnAAL2SessionCanChangeThePassword(t *testing.T) {
	client := newMFAClient(t, emailOff)
	_, session := client.verifiedSession()

	recorder := client.send(http.MethodPut, "/user", `{"password":"another long passphrase here"}`, session.AccessToken)

	assert.Equal(t, http.StatusOK, recorder.Code, recorder.Body.String())
}

func TestAnAAL2SessionCanRemoveTheFactor(t *testing.T) {
	client := newMFAClient(t, emailOff)
	enrolment, session := client.verifiedSession()

	recorder := client.send(http.MethodDelete, "/factors/"+enrolment.ID, "", session.AccessToken)

	assert.Equal(t, http.StatusNoContent, recorder.Code, recorder.Body.String())
	assert.Empty(t, client.currentUser(session.AccessToken).Factors)
}

func TestEnrollingAgainReplacesTheUnverifiedFactor(t *testing.T) {
	client := newMFAClient(t, emailOff)
	session := client.signUp()
	client.enrol(session.AccessToken, "Phone")

	second := client.enrol(session.AccessToken, "Phone")

	assert.Equal(t, []factorBody{{ID: second.ID, FriendlyName: "Phone", FactorType: "totp", Status: "unverified"}}, client.currentUser(session.AccessToken).Factors)
}

func TestFriendlyNamesAreUniquePerUser(t *testing.T) {
	client := newMFAClient(t, emailOff)
	_, session := client.verifiedSession()

	recorder := client.send(http.MethodPost, "/factors", `{"factor_type":"totp","friendly_name":"Phone"}`, session.AccessToken)

	assert.Equal(t, http.StatusConflict, recorder.Code)
	assert.Equal(t, detailedError{
		Error: "factor_name_taken", Message: "the user already has a factor with this friendly_name", Parameter: "friendly_name",
	}, decodeDetailedError(t, recorder))
}

func TestOnlyTOTPFactorsCanBeEnrolled(t *testing.T) {
	client := newMFAClient(t, emailOff)
	session := client.signUp()

	recorder := client.send(http.MethodPost, "/factors", `{"factor_type":"totb"}`, session.AccessToken)

	assert.Equal(t, http.StatusBadRequest, recorder.Code)
	assert.Equal(t, detailedError{
		Error: "invalid_request", Reason: "unknown_factor_type", Message: "factor_type must be totp",
		Parameter: "factor_type", Expected: []string{"totp"}, Suggestion: "totp",
	}, decodeDetailedError(t, recorder))
}

func TestFactorRoutesAnswer503WithoutAnEncryptionKey(t *testing.T) {
	client := newAPIClient(t)
	session := client.signUp()

	recorder := client.send(http.MethodPost, "/factors", `{"factor_type":"totp"}`, session.AccessToken)

	assert.Equal(t, http.StatusServiceUnavailable, recorder.Code)
	assert.Equal(t, "mfa_disabled", decodeDetailedError(t, recorder).Error)
}

func TestSettingsTellWhetherSecondFactorsAreOn(t *testing.T) {
	client := newMFAClient(t, emailOff)

	recorder := client.send(http.MethodGet, "/settings", "", "")

	assert.JSONEq(t, `{"providers":["email"],"signup_enabled":true,"email_enabled":false,"email_confirmation_required":false,"mfa_enabled":true,"anonymous_sign_in_enabled":true,"password_min_length":15}`, recorder.Body.String())
}

func TestAnAdministratorCanRemoveTheFactorOfAUserWhoLostTheirDevice(t *testing.T) {
	client := newMFAClient(t, emailOff)
	enrolment, session := client.verifiedSession()
	userID := client.currentUser(session.AccessToken).ID

	recorder := client.sendAs("service_role", http.MethodDelete, "/admin/users/"+userID+"/factors/"+enrolment.ID, "")

	assert.Equal(t, http.StatusNoContent, recorder.Code, recorder.Body.String())
	assert.Empty(t, client.currentUser(session.AccessToken).Factors)
}

func TestASignedInUserCannotUseTheAdministratorFactorRoute(t *testing.T) {
	client := newMFAClient(t, emailOff)
	enrolment, session := client.verifiedSession()
	userID := client.currentUser(session.AccessToken).ID

	recorder := client.sendAs("authenticated", http.MethodDelete, "/admin/users/"+userID+"/factors/"+enrolment.ID, "")

	assert.Equal(t, http.StatusForbidden, recorder.Code)
}
