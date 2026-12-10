package account_test

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/baseveo/baseveo-auth/internal/accesstoken"
	"github.com/baseveo/baseveo-auth/internal/account"
)

type recoveryCodesBody struct {
	Codes []string `json:"codes"`
}

type recoveryCodesStatusBody struct {
	Remaining int     `json:"remaining"`
	CreatedAt *string `json:"created_at"`
}

func (client mfaClient) generateRecoveryCodes(accessToken string) []string {
	client.t.Helper()
	recorder := client.send(http.MethodPost, "/recovery-codes", "", accessToken)
	require.Equal(client.t, http.StatusOK, recorder.Code, recorder.Body.String())
	return decode[recoveryCodesBody](client.t, recorder).Codes
}

func (client mfaClient) recoveryCodesStatus(accessToken string) recoveryCodesStatusBody {
	client.t.Helper()
	recorder := client.send(http.MethodGet, "/recovery-codes", "", accessToken)
	require.Equal(client.t, http.StatusOK, recorder.Code, recorder.Body.String())
	return decode[recoveryCodesStatusBody](client.t, recorder)
}

func (client mfaClient) verifyRecoveryCode(accessToken, code string) *httptest.ResponseRecorder {
	client.t.Helper()
	return client.send(http.MethodPost, "/recovery-codes/verify", `{"code":"`+code+`"}`, accessToken)
}

// passwordSession signs alice in again with her password alone: an aal1 session, as after losing
// the device of her second factor.
func (client mfaClient) passwordSession() sessionBody {
	client.t.Helper()
	recorder := client.send(http.MethodPost, "/token?grant_type=password", `{"email":"alice@example.com","password":"correct horse battery staple"}`, "")
	require.Equal(client.t, http.StatusOK, recorder.Code, recorder.Body.String())
	return decode[sessionBody](client.t, recorder)
}

func TestRecoveryCodesAreTenDistinctCodesOfTenCharacters(t *testing.T) {
	client := newMFAClient(t, emailOff)
	_, session := client.verifiedSession()

	codes := client.generateRecoveryCodes(session.AccessToken)

	require.Len(t, codes, 10)
	for _, code := range codes {
		assert.Regexp(t, `^[0-9a-hjkmnp-tv-z]{5}-[0-9a-hjkmnp-tv-z]{5}$`, code)
	}
	assert.Len(t, uniqueStrings(codes), 10)
}

func TestRecoveryCodesNeedAVerifiedFactor(t *testing.T) {
	client := newMFAClient(t, emailOff)
	session := client.signUp()
	client.enrol(session.AccessToken, "Phone")

	recorder := client.send(http.MethodPost, "/recovery-codes", "", session.AccessToken)

	assert.Equal(t, http.StatusUnprocessableEntity, recorder.Code)
	assert.Equal(t, detailedError{
		Error: "no_verified_factor", Message: "recovery codes need a verified factor first",
	}, decodeDetailedError(t, recorder))
}

func TestAnAAL1SessionCannotGenerateRecoveryCodes(t *testing.T) {
	client := newMFAClient(t, emailOff)
	client.verifiedSession()

	recorder := client.send(http.MethodPost, "/recovery-codes", "", client.passwordSession().AccessToken)

	assert.Equal(t, http.StatusForbidden, recorder.Code)
	assert.Equal(t, "insufficient_aal", decodeDetailedError(t, recorder).Error)
}

func TestARecoveryCodeRaisesTheSessionToAAL2(t *testing.T) {
	client := newMFAClient(t, emailOff)
	_, session := client.verifiedSession()
	codes := client.generateRecoveryCodes(session.AccessToken)
	lost := client.passwordSession()

	recorder := client.verifyRecoveryCode(lost.AccessToken, codes[3])

	require.Equal(t, http.StatusOK, recorder.Code, recorder.Body.String())
	claims := client.claims(decode[sessionBody](t, recorder).AccessToken)
	assert.Equal(t, account.AAL2, claims.AAL)
	assert.Equal(t, []accesstoken.Method{
		{Method: "password", Timestamp: client.clock.Now().Unix()}, {Method: "recovery_code", Timestamp: client.clock.Now().Unix()},
	}, claims.AMR)
}

func TestARecoveryCodeLetsTheUserReplaceTheLostFactor(t *testing.T) {
	client := newMFAClient(t, emailOff)
	enrolment, session := client.verifiedSession()
	codes := client.generateRecoveryCodes(session.AccessToken)
	recorder := client.verifyRecoveryCode(client.passwordSession().AccessToken, codes[0])
	require.Equal(t, http.StatusOK, recorder.Code, recorder.Body.String())
	recovered := decode[sessionBody](t, recorder)

	removal := client.send(http.MethodDelete, "/factors/"+enrolment.ID, "", recovered.AccessToken)
	replacement := client.send(http.MethodPost, "/factors", `{"factor_type":"totp","friendly_name":"New phone"}`, recovered.AccessToken)

	assert.Equal(t, http.StatusNoContent, removal.Code, removal.Body.String())
	assert.Equal(t, http.StatusOK, replacement.Code, replacement.Body.String())
}

func TestARecoveryCodeWorksOnce(t *testing.T) {
	client := newMFAClient(t, emailOff)
	_, session := client.verifiedSession()
	codes := client.generateRecoveryCodes(session.AccessToken)
	first := client.verifyRecoveryCode(client.passwordSession().AccessToken, codes[0])
	require.Equal(t, http.StatusOK, first.Code, first.Body.String())

	second := client.verifyRecoveryCode(client.passwordSession().AccessToken, codes[0])

	assert.Equal(t, http.StatusBadRequest, second.Code)
	assert.Equal(t, detailedError{
		Error: "mfa_verification_failed", Reason: "invalid_code", Message: "wrong or already used recovery code", Parameter: "code",
	}, decodeDetailedError(t, second))
}

func TestARecoveryCodeIsReadWithoutHyphenSpacesOrCapitals(t *testing.T) {
	tests := []struct {
		name   string
		typing func(code string) string
	}{
		{name: "without hyphen", typing: func(code string) string { return strings.ReplaceAll(code, "-", "") }},
		{name: "with spaces", typing: func(code string) string { return " " + strings.ReplaceAll(code, "-", " ") + " " }},
		{name: "in capitals", typing: strings.ToUpper},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			client := newMFAClient(t, emailOff)
			_, session := client.verifiedSession()
			codes := client.generateRecoveryCodes(session.AccessToken)

			recorder := client.verifyRecoveryCode(client.passwordSession().AccessToken, test.typing(codes[0]))

			assert.Equal(t, http.StatusOK, recorder.Code, recorder.Body.String())
		})
	}
}

func TestWrongRecoveryCodesAreRefused(t *testing.T) {
	tests := []struct {
		name string
		code string
	}{
		{name: "unknown code", code: "00000-00000"},
		{name: "too short", code: "00000"},
		{name: "letter outside the alphabet", code: "uuuuu-uuuuu"},
		{name: "empty", code: ""},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			client := newMFAClient(t, emailOff)
			_, session := client.verifiedSession()
			client.generateRecoveryCodes(session.AccessToken)

			recorder := client.verifyRecoveryCode(client.passwordSession().AccessToken, test.code)

			assert.Equal(t, http.StatusBadRequest, recorder.Code)
			assert.Equal(t, "invalid_code", decodeDetailedError(t, recorder).Reason)
		})
	}
}

func TestAnotherUsersRecoveryCodeIsRefused(t *testing.T) {
	client := newMFAClient(t, emailOff)
	_, session := client.verifiedSession()
	codes := client.generateRecoveryCodes(session.AccessToken)
	bob := client.send(http.MethodPost, "/signup", `{"email":"bob@example.com","password":"correct horse battery staple"}`, "")
	require.Equal(t, http.StatusCreated, bob.Code, bob.Body.String())

	recorder := client.verifyRecoveryCode(decode[sessionBody](t, bob).AccessToken, codes[0])

	assert.Equal(t, "invalid_code", decodeDetailedError(t, recorder).Reason)
}

func TestGeneratingRecoveryCodesAgainReplacesThePreviousOnes(t *testing.T) {
	client := newMFAClient(t, emailOff)
	_, session := client.verifiedSession()
	previous := client.generateRecoveryCodes(session.AccessToken)
	client.generateRecoveryCodes(session.AccessToken)

	recorder := client.verifyRecoveryCode(client.passwordSession().AccessToken, previous[0])

	assert.Equal(t, "invalid_code", decodeDetailedError(t, recorder).Reason)
}

func TestTheStatusCountsTheRemainingRecoveryCodes(t *testing.T) {
	client := newMFAClient(t, emailOff)
	_, session := client.verifiedSession()
	assert.Equal(t, recoveryCodesStatusBody{}, client.recoveryCodesStatus(session.AccessToken))
	codes := client.generateRecoveryCodes(session.AccessToken)
	recorder := client.verifyRecoveryCode(client.passwordSession().AccessToken, codes[0])
	require.Equal(t, http.StatusOK, recorder.Code, recorder.Body.String())

	status := client.recoveryCodesStatus(session.AccessToken)

	assert.Equal(t, 9, status.Remaining)
	require.NotNil(t, status.CreatedAt)
	assert.Equal(t, client.clock.Now().UTC().Format("2006-01-02T15:04:05Z07:00"), *status.CreatedAt)
}

func TestRemovingTheLastVerifiedFactorRemovesTheRecoveryCodes(t *testing.T) {
	client := newMFAClient(t, emailOff)
	enrolment, session := client.verifiedSession()
	codes := client.generateRecoveryCodes(session.AccessToken)
	removal := client.send(http.MethodDelete, "/factors/"+enrolment.ID, "", session.AccessToken)
	require.Equal(t, http.StatusNoContent, removal.Code, removal.Body.String())

	recorder := client.verifyRecoveryCode(client.passwordSession().AccessToken, codes[0])

	assert.Equal(t, "invalid_code", decodeDetailedError(t, recorder).Reason)
	assert.Equal(t, 0, client.recoveryCodesStatus(session.AccessToken).Remaining)
}

func TestRemovingAFactorKeepsTheRecoveryCodesWhileAnotherIsVerified(t *testing.T) {
	client := newMFAClient(t, emailOff)
	_, session := client.verifiedSession()
	second := client.enrol(session.AccessToken, "Tablet")
	challenge := client.challenge(session.AccessToken, second.ID)
	verified := client.verify(session.AccessToken, second.ID, challenge.ID, client.codeAt(second, 0))
	require.Equal(t, http.StatusOK, verified.Code, verified.Body.String())
	session = decode[sessionBody](t, verified)
	client.generateRecoveryCodes(session.AccessToken)

	removal := client.send(http.MethodDelete, "/factors/"+second.ID, "", session.AccessToken)

	require.Equal(t, http.StatusNoContent, removal.Code, removal.Body.String())
	assert.Equal(t, 10, client.recoveryCodesStatus(session.AccessToken).Remaining)
}

func TestAnAdministratorRemovingTheLastFactorRemovesTheRecoveryCodes(t *testing.T) {
	client := newMFAClient(t, emailOff)
	enrolment, session := client.verifiedSession()
	client.generateRecoveryCodes(session.AccessToken)
	userID := client.currentUser(session.AccessToken).ID

	recorder := client.sendAs("service_role", http.MethodDelete, "/admin/users/"+userID+"/factors/"+enrolment.ID, "")

	require.Equal(t, http.StatusNoContent, recorder.Code, recorder.Body.String())
	assert.Equal(t, 0, client.recoveryCodesStatus(session.AccessToken).Remaining)
}

func TestRecoveryCodeRoutesAnswer503WithoutAnEncryptionKey(t *testing.T) {
	client := newAPIClient(t)
	session := client.signUp()

	recorder := client.send(http.MethodPost, "/recovery-codes/verify", `{"code":"00000-00000"}`, session.AccessToken)

	assert.Equal(t, http.StatusServiceUnavailable, recorder.Code)
	assert.Equal(t, "mfa_disabled", decodeDetailedError(t, recorder).Error)
}

func TestRecoveryCodeRoutesNeedASignedInUser(t *testing.T) {
	client := newMFAClient(t, emailOff)

	recorder := client.send(http.MethodGet, "/recovery-codes", "", "")

	assert.Equal(t, http.StatusUnauthorized, recorder.Code)
}

func uniqueStrings(values []string) map[string]bool {
	unique := map[string]bool{}
	for _, value := range values {
		unique[value] = true
	}
	return unique
}
