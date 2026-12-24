package encryption_test

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/baseveo/baseveo-auth/internal/encryption"
)

func newKey(t *testing.T, fill byte) *encryption.Key {
	t.Helper()
	key, err := encryption.ParseKey(base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{fill}, encryption.KeyBytes)))
	require.NoError(t, err)
	return key
}

func TestOpenReturnsWhatWasSealed(t *testing.T) {
	key := newKey(t, 1)
	sealed, err := key.Seal(rand.Reader, []byte("secret"), []byte("factor-1"))
	require.NoError(t, err)

	opened, err := key.Open(sealed, []byte("factor-1"))

	require.NoError(t, err)
	assert.Equal(t, []byte("secret"), opened)
}

func TestSealedSecretDoesNotContainThePlaintext(t *testing.T) {
	sealed, err := newKey(t, 1).Seal(rand.Reader, []byte("secret"), nil)

	require.NoError(t, err)
	assert.NotContains(t, string(sealed), "secret")
}

func TestOpenRefusesASecretMovedToAnotherFactor(t *testing.T) {
	key := newKey(t, 1)
	sealed, err := key.Seal(rand.Reader, []byte("secret"), []byte("factor-1"))
	require.NoError(t, err)

	_, err = key.Open(sealed, []byte("factor-2"))

	assert.ErrorIs(t, err, encryption.ErrCannotOpen)
}

func TestOpenRefusesASecretSealedWithAnotherKey(t *testing.T) {
	sealed, err := newKey(t, 1).Seal(rand.Reader, []byte("secret"), nil)
	require.NoError(t, err)

	_, err = newKey(t, 2).Open(sealed, nil)

	assert.ErrorIs(t, err, encryption.ErrCannotOpen)
}

func TestOpenRefusesAnUnknownVersion(t *testing.T) {
	key := newKey(t, 1)
	sealed, err := key.Seal(rand.Reader, []byte("secret"), nil)
	require.NoError(t, err)
	sealed[0] = 9

	_, err = key.Open(sealed, nil)

	assert.ErrorIs(t, err, encryption.ErrCannotOpen)
}

func TestOpenRefusesATruncatedSecret(t *testing.T) {
	_, err := newKey(t, 1).Open([]byte{1, 2, 3}, nil)

	assert.ErrorIs(t, err, encryption.ErrCannotOpen)
}

func TestParseKeyRefusesAKeyOfTheWrongSize(t *testing.T) {
	_, err := encryption.ParseKey(base64.StdEncoding.EncodeToString([]byte("short")))

	assert.ErrorIs(t, err, encryption.ErrInvalidKey)
}

func TestParseKeyRefusesInvalidBase64(t *testing.T) {
	_, err := encryption.ParseKey("not base64!")

	assert.ErrorIs(t, err, encryption.ErrInvalidKey)
}

func TestGenerateKeyGivesAKeyParseKeyAccepts(t *testing.T) {
	encoded, err := encryption.GenerateKey(rand.Reader)
	require.NoError(t, err)

	_, err = encryption.ParseKey(encoded)

	assert.NoError(t, err)
}

func TestDigestIsTheSameForTheSameMessageAndKey(t *testing.T) {
	first, second := newKey(t, 1), newKey(t, 1)

	assert.Equal(t, first.Digest([]byte("code")), second.Digest([]byte("code")))
}

func TestDigestDependsOnTheMessageAndTheKey(t *testing.T) {
	digest := newKey(t, 1).Digest([]byte("code"))

	assert.NotEqual(t, digest, newKey(t, 1).Digest([]byte("other")))
	assert.NotEqual(t, digest, newKey(t, 2).Digest([]byte("code")))
	assert.Len(t, digest, 32)
}

func TestDerivedKeysDifferByUseAndSecret(t *testing.T) {
	key, err := encryption.DeriveKey("secret", "use")
	require.NoError(t, err)
	same, err := encryption.DeriveKey("secret", "use")
	require.NoError(t, err)
	otherUse, err := encryption.DeriveKey("secret", "other use")
	require.NoError(t, err)
	otherSecret, err := encryption.DeriveKey("other secret", "use")
	require.NoError(t, err)

	assert.Equal(t, key.ID(), same.ID())
	assert.NotEqual(t, key.ID(), otherUse.ID())
	assert.NotEqual(t, key.ID(), otherSecret.ID())
}
