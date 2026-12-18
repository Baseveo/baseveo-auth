package account_test

import (
	"bytes"
	"encoding/base64"
	"io"
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/baseveo/baseveo-auth/internal/account"
	"github.com/baseveo/baseveo-auth/internal/encryption"
)

// switchableKey stands for the keyring of a restarted service: Switch is a new configuration
// over the same database.
type switchableKey struct {
	current *encryption.Keyring
}

func (key *switchableKey) Seal(random io.Reader, plaintext, associatedData []byte) ([]byte, string, error) {
	return key.current.Seal(random, plaintext, associatedData)
}

func (key *switchableKey) Open(sealed, associatedData []byte) ([]byte, error) {
	return key.current.Open(sealed, associatedData)
}

func (key *switchableKey) Digest(message []byte) encryption.KeyedDigest {
	return key.current.Digest(message)
}

func (key *switchableKey) Digests(message []byte) []encryption.KeyedDigest {
	return key.current.Digests(message)
}

func testKeyring(t *testing.T, writerID string, fills map[string]byte) *encryption.Keyring {
	t.Helper()
	keys := make(map[string]*encryption.Key, len(fills))
	for id, fill := range fills {
		key, err := encryption.ParseKey(base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{fill}, encryption.KeyBytes)))
		require.NoError(t, err)
		keys[id] = key
	}
	keyring, err := encryption.NewKeyring(keys, writerID)
	require.NoError(t, err)
	return keyring
}

// newRotatingMFAClient starts with the legacy key alone, as every installation before key IDs.
func newRotatingMFAClient(t *testing.T) (mfaClient, *switchableKey) {
	t.Helper()
	key := &switchableKey{current: testKeyring(t, encryption.LegacyKeyID, map[string]byte{encryption.LegacyKeyID: 3})}
	return mfaClient{newAPIClientFromFixture(t, newFixtureWith(t, emailOff, func(dependencies *account.Dependencies) {
		dependencies.FactorKey = key
	}))}, key
}

// switchToNewKey writes with a new key and keeps the legacy one for what it sealed.
func (key *switchableKey) switchToNewKey(t *testing.T) {
	key.current = testKeyring(t, "2027", map[string]byte{encryption.LegacyKeyID: 3, "2027": 4})
}

func TestAFactorEnrolledBeforeTheKeySwitchStillVerifiesAfterIt(t *testing.T) {
	client, key := newRotatingMFAClient(t)
	enrolment, _ := client.verifiedSession()
	key.switchToNewKey(t)
	client.clock.Advance(time.Minute)
	session := client.passwordSession()
	challenge := client.challenge(session.AccessToken, enrolment.ID)

	recorder := client.verify(session.AccessToken, enrolment.ID, challenge.ID, client.codeAt(enrolment, 0))

	require.Equal(t, http.StatusOK, recorder.Code, recorder.Body.String())
}

func TestARecoveryCodeIssuedBeforeTheKeySwitchStillWorksAfterIt(t *testing.T) {
	client, key := newRotatingMFAClient(t)
	_, session := client.verifiedSession()
	codes := client.generateRecoveryCodes(session.AccessToken)
	key.switchToNewKey(t)
	lost := client.passwordSession()

	recorder := client.verifyRecoveryCode(lost.AccessToken, codes[0])

	require.Equal(t, http.StatusOK, recorder.Code, recorder.Body.String())
}

func TestFactorsAndCodesCreatedAfterTheSwitchUseTheNewKey(t *testing.T) {
	client, key := newRotatingMFAClient(t)
	key.switchToNewKey(t)

	enrolment, session := client.verifiedSession()
	client.generateRecoveryCodes(session.AccessToken)

	keyIDs := client.fixture.store.keyIDs()
	assert.Equal(t, map[string]string{enrolment.ID: "2027"}, keyIDs.factors)
	assert.Equal(t, []string{"2027"}, keyIDs.recoveryCodes)
}

func TestAFactorWhoseKeyWasRemovedIsAnErrorNotAWrongCode(t *testing.T) {
	client, key := newRotatingMFAClient(t)
	enrolment, _ := client.verifiedSession()
	key.current = testKeyring(t, "2027", map[string]byte{"2027": 4})
	session := client.passwordSession()
	challenge := client.challenge(session.AccessToken, enrolment.ID)

	recorder := client.verify(session.AccessToken, enrolment.ID, challenge.ID, client.codeAt(enrolment, 0))

	assert.Equal(t, http.StatusInternalServerError, recorder.Code, recorder.Body.String())
	assert.NotContains(t, recorder.Body.String(), "2027")
}
