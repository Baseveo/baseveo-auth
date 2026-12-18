package encryption_test

import (
	"bytes"
	"crypto/rand"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/baseveo/baseveo-auth/internal/encryption"
)

// fixedRandom makes nonces deterministic, so that a test reads the same bytes on every run.
func fixedRandom() *bytes.Reader {
	return bytes.NewReader(bytes.Repeat([]byte{7}, 1024))
}

func newKeyring(t *testing.T, writerID string, keys map[string]byte) *encryption.Keyring {
	t.Helper()
	parsed := make(map[string]*encryption.Key, len(keys))
	for id, fill := range keys {
		parsed[id] = newKey(t, fill)
	}
	keyring, err := encryption.NewKeyring(parsed, writerID)
	require.NoError(t, err)
	return keyring
}

func TestKeyringSealsUnderTheWritingKeyAndOpensIt(t *testing.T) {
	keyring := newKeyring(t, "2027", map[string]byte{encryption.LegacyKeyID: 1, "2027": 2})

	sealed, keyID, err := keyring.Seal(fixedRandom(), []byte("secret"), []byte("factor-1"))
	require.NoError(t, err)
	opened, err := keyring.Open(sealed, []byte("factor-1"))

	require.NoError(t, err)
	assert.Equal(t, "2027", keyID)
	assert.Equal(t, []byte("secret"), opened)
	assert.NotContains(t, string(sealed), "secret")
}

func TestTheLegacyKeyStillWritesWhatAnOlderInstanceReads(t *testing.T) {
	keyring := newKeyring(t, encryption.LegacyKeyID, map[string]byte{encryption.LegacyKeyID: 1, "2027": 2})

	sealed, keyID, err := keyring.Seal(fixedRandom(), []byte("secret"), []byte("factor-1"))
	require.NoError(t, err)
	opened, err := newKey(t, 1).Open(sealed, []byte("factor-1"))

	require.NoError(t, err)
	assert.Equal(t, encryption.LegacyKeyID, keyID)
	assert.Equal(t, []byte("secret"), opened)
}

func TestKeyringOpensSecretsSealedBeforeAndAfterTheSwitch(t *testing.T) {
	before, err := newKey(t, 1).Seal(fixedRandom(), []byte("old secret"), []byte("factor-1"))
	require.NoError(t, err)
	after, _, err := newKeyring(t, "2027", map[string]byte{"2027": 2}).Seal(fixedRandom(), []byte("new secret"), []byte("factor-2"))
	require.NoError(t, err)
	keyring := newKeyring(t, "2027", map[string]byte{encryption.LegacyKeyID: 1, "2027": 2})

	openedBefore, errBefore := keyring.Open(before, []byte("factor-1"))
	openedAfter, errAfter := keyring.Open(after, []byte("factor-2"))

	require.NoError(t, errBefore)
	require.NoError(t, errAfter)
	assert.Equal(t, []byte("old secret"), openedBefore)
	assert.Equal(t, []byte("new secret"), openedAfter)
}

func TestKeyIDOfNamesTheKeyEachSecretNeeds(t *testing.T) {
	legacy, err := newKey(t, 1).Seal(fixedRandom(), []byte("secret"), nil)
	require.NoError(t, err)
	current, _, err := newKeyring(t, "2027", map[string]byte{"2027": 2}).Seal(fixedRandom(), []byte("secret"), nil)
	require.NoError(t, err)
	tests := []struct {
		name     string
		sealed   []byte
		expected string
	}{
		{name: "sealed before key IDs", sealed: legacy, expected: encryption.LegacyKeyID},
		{name: "sealed under a named key", sealed: current, expected: "2027"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			keyID, err := encryption.KeyIDOf(test.sealed)

			require.NoError(t, err)
			assert.Equal(t, test.expected, keyID)
		})
	}
}

func TestKeyringRefusesSecretsItCannotTrust(t *testing.T) {
	writer := newKeyring(t, "2027", map[string]byte{"2027": 2, "2028": 3})
	sealed, _, err := writer.Seal(fixedRandom(), []byte("secret"), []byte("factor-1"))
	require.NoError(t, err)
	legacy, err := newKey(t, 1).Seal(fixedRandom(), []byte("secret"), []byte("factor-1"))
	require.NoError(t, err)
	// The header names 2028 instead of 2027: the authenticated header no longer matches.
	renamed := bytes.Replace(bytes.Clone(sealed), []byte("2027"), []byte("2028"), 1)
	altered := bytes.Clone(sealed)
	altered[len(altered)-1] ^= 1
	tests := []struct {
		name           string
		keyring        *encryption.Keyring
		sealed         []byte
		associatedData string
		expected       error
	}{
		{name: "altered ciphertext", keyring: writer, sealed: altered, associatedData: "factor-1", expected: encryption.ErrCannotOpen},
		{name: "key ID rewritten to another known key", keyring: writer, sealed: renamed, associatedData: "factor-1", expected: encryption.ErrCannotOpen},
		{name: "secret moved to another factor", keyring: writer, sealed: sealed, associatedData: "factor-2", expected: encryption.ErrCannotOpen},
		{name: "key missing from the keyring", keyring: newKeyring(t, "2028", map[string]byte{"2028": 3}), sealed: sealed, associatedData: "factor-1", expected: encryption.ErrUnknownKey},
		{name: "legacy secret without the legacy key", keyring: writer, sealed: legacy, associatedData: "factor-1", expected: encryption.ErrUnknownKey},
		{name: "truncated header", keyring: writer, sealed: sealed[:3], associatedData: "factor-1", expected: encryption.ErrCannotOpen},
		{name: "unknown version", keyring: writer, sealed: append([]byte{9}, sealed[1:]...), associatedData: "factor-1", expected: encryption.ErrCannotOpen},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			_, err := test.keyring.Open(test.sealed, []byte(test.associatedData))

			require.ErrorIs(t, err, test.expected)
		})
	}
}

func TestEverySealDrawsItsOwnNonce(t *testing.T) {
	keyring := newKeyring(t, "2027", map[string]byte{"2027": 2})

	first, _, errFirst := keyring.Seal(rand.Reader, []byte("secret"), nil)
	second, _, errSecond := keyring.Seal(rand.Reader, []byte("secret"), nil)

	require.NoError(t, errFirst)
	require.NoError(t, errSecond)
	assert.NotEqual(t, first, second)
}

func TestDigestsRecognizeCodesStoredUnderEveryKey(t *testing.T) {
	keyring := newKeyring(t, "2027", map[string]byte{encryption.LegacyKeyID: 1, "2027": 2})

	written := keyring.Digest([]byte("code"))
	candidates := keyring.Digests([]byte("code"))

	assert.Equal(t, "2027", written.KeyID)
	assert.Equal(t, []encryption.KeyedDigest{
		written,
		{KeyID: encryption.LegacyKeyID, Digest: newKey(t, 1).Digest([]byte("code"))},
	}, candidates)
}

func TestNewKeyringRefusesAnUnsafeKeyring(t *testing.T) {
	tests := []struct {
		name     string
		keys     map[string]byte
		writerID string
		expected error
	}{
		{name: "no key", keys: map[string]byte{}, writerID: "2027", expected: encryption.ErrUnknownKey},
		{name: "writing key not in the keyring", keys: map[string]byte{"2027": 2}, writerID: "2028", expected: encryption.ErrUnknownKey},
		{name: "same key under two IDs", keys: map[string]byte{"2027": 2, "2028": 2}, writerID: "2027", expected: encryption.ErrReusedKey},
		{name: "ID with a separator", keys: map[string]byte{"20:27": 2}, writerID: "20:27", expected: encryption.ErrInvalidKeyID},
		{name: "ID in capitals", keys: map[string]byte{"Key": 2}, writerID: "Key", expected: encryption.ErrInvalidKeyID},
		{name: "ID too long", keys: map[string]byte{"a234567890123456789012345678901234": 2}, writerID: "a234567890123456789012345678901234", expected: encryption.ErrInvalidKeyID},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			parsed := make(map[string]*encryption.Key, len(test.keys))
			for id, fill := range test.keys {
				parsed[id] = newKey(t, fill)
			}

			_, err := encryption.NewKeyring(parsed, test.writerID)

			require.ErrorIs(t, err, test.expected)
		})
	}
}
