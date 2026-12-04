package password_test

import (
	"math/rand/v2"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/marcforlacroix/baseforge-auth/internal/password"
)

// cheapParameters keep the tests fast; the format and checks are the same as in production.
var cheapParameters = password.Parameters{Memory: 64, Iterations: 1, Parallelism: 1, SaltLength: 16, KeyLength: 32}

func newHasher() *password.Hasher {
	return password.NewHasher(cheapParameters, rand.NewChaCha8([32]byte{1}))
}

func TestVerifyAcceptsTheHashedPassword(t *testing.T) {
	hasher := newHasher()
	hash, err := hasher.Hash("correct horse battery staple")
	require.NoError(t, err)

	matches, err := hasher.Verify("correct horse battery staple", hash)

	require.NoError(t, err)
	assert.True(t, matches)
}

func TestVerifyRejectsAnotherPassword(t *testing.T) {
	hasher := newHasher()
	hash, err := hasher.Hash("correct horse battery staple")
	require.NoError(t, err)

	matches, err := hasher.Verify("correct horse battery stapler", hash)

	require.NoError(t, err)
	assert.False(t, matches)
}

func TestHashUsesAFreshSaltEachTime(t *testing.T) {
	hasher := newHasher()

	first, firstErr := hasher.Hash("same password")
	second, secondErr := hasher.Hash("same password")

	require.NoError(t, firstErr)
	require.NoError(t, secondErr)
	assert.NotEqual(t, first, second)
}

func TestHashUsesThePHCFormat(t *testing.T) {
	hasher := newHasher()

	hash, err := hasher.Hash("correct horse battery staple")

	require.NoError(t, err)
	assert.Regexp(t, `^\$argon2id\$v=19\$m=64,t=1,p=1\$[A-Za-z0-9+/]{22}\$[A-Za-z0-9+/]{43}$`, hash)
}

func TestVerifyAcceptsHashesMadeWithOtherParameters(t *testing.T) {
	strongerHasher := password.NewHasher(
		password.Parameters{Memory: 128, Iterations: 2, Parallelism: 1, SaltLength: 16, KeyLength: 32},
		rand.NewChaCha8([32]byte{2}),
	)
	hash, err := strongerHasher.Hash("correct horse battery staple")
	require.NoError(t, err)

	matches, err := newHasher().Verify("correct horse battery staple", hash)

	require.NoError(t, err)
	assert.True(t, matches)
}

func TestVerifyRejectsMalformedHashes(t *testing.T) {
	tests := []struct {
		name string
		hash string
	}{
		{name: "empty", hash: ""},
		{name: "bcrypt hash", hash: "$2a$10$abcdefghijklmnopqrstuuABCDEFGHIJKLMNOPQRSTUVWXYZ01234"},
		{name: "unknown version", hash: "$argon2id$v=16$m=64,t=1,p=1$c2FsdHNhbHRzYWx0c2FsdA$a2V5"},
		{name: "missing parameters", hash: "$argon2id$v=19$$c2FsdHNhbHRzYWx0c2FsdA$a2V5"},
		{name: "salt not base64", hash: "$argon2id$v=19$m=64,t=1,p=1$***$a2V5"},
		{name: "empty key", hash: "$argon2id$v=19$m=64,t=1,p=1$c2FsdHNhbHRzYWx0c2FsdA$"},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			_, err := newHasher().Verify("any password", test.hash)

			require.ErrorIs(t, err, password.ErrMalformedHash)
		})
	}
}
