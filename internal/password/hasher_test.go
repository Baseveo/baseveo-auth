package password_test

import (
	"math/rand/v2"
	"sync/atomic"
	"testing"
	"testing/synctest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/baseveo/baseveo-auth/internal/password"
)

// cheapParameters keep the tests fast; the format and checks are the same as in production.
var cheapParameters = password.Parameters{Memory: 64, Iterations: 1, Parallelism: 1, SaltLength: 16, KeyLength: 32}

// unlimited is a concurrency limit the tests never reach.
const unlimited = 64

func newHasher() *password.Hasher {
	return password.NewHasher(cheapParameters, rand.NewChaCha8([32]byte{1}), unlimited)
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
		unlimited,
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

func TestRecommendedParametersFollowTheSecondRFC9106Profile(t *testing.T) {
	expected := password.Parameters{Memory: 64 * 1024, Iterations: 3, Parallelism: 4, SaltLength: 16, KeyLength: 32}

	assert.Equal(t, expected, password.RecommendedParameters)
}

func TestNeedsRehashTellsWhetherAHashWasMadeWithOtherParameters(t *testing.T) {
	tests := []struct {
		name     string
		hash     string
		expected bool
	}{
		{name: "current parameters", hash: "$argon2id$v=19$m=64,t=1,p=1$c2FsdHNhbHRzYWx0c2FsdA$" + key32, expected: false},
		{name: "older OWASP minimum", hash: "$argon2id$v=19$m=19456,t=2,p=1$c2FsdHNhbHRzYWx0c2FsdA$" + key32, expected: true},
		{name: "other parallelism", hash: "$argon2id$v=19$m=64,t=1,p=2$c2FsdHNhbHRzYWx0c2FsdA$" + key32, expected: true},
		{name: "shorter key", hash: "$argon2id$v=19$m=64,t=1,p=1$c2FsdHNhbHRzYWx0c2FsdA$a2V5", expected: true},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			needed, err := newHasher().NeedsRehash(test.hash)

			require.NoError(t, err)
			assert.Equal(t, test.expected, needed)
		})
	}
}

func TestNeedsRehashRejectsAMalformedHash(t *testing.T) {
	_, err := newHasher().NeedsRehash("$2a$10$abcdefghijklmnopqrstuuABCDEFGHIJKLMNOPQRSTUVWXYZ01234")

	require.ErrorIs(t, err, password.ErrMalformedHash)
}

// key32 is a base64 32-byte key, the length cheapParameters produce.
const key32 = "a2V5a2V5a2V5a2V5a2V5a2V5a2V5a2V5a2V5a2V5a2U"

// gatedReader hands out salt bytes only when the test lets it, and counts the hashes that
// reached it. A hash blocked here holds its place in the concurrency limit.
type gatedReader struct {
	open    chan struct{}
	reached atomic.Int32
}

func (reader *gatedReader) Read(buffer []byte) (int, error) {
	reader.reached.Add(1)
	<-reader.open
	return len(buffer), nil
}

func TestHashesBeyondTheConcurrencyLimitWaitForAFreeSlot(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		reader := &gatedReader{open: make(chan struct{})}
		hasher := password.NewHasher(cheapParameters, reader, 1)
		results := make(chan error, 2)
		hash := func() {
			_, err := hasher.Hash("correct horse battery staple")
			results <- err
		}

		go hash()
		go hash()
		synctest.Wait()
		reachedWhileFirstRuns := reader.reached.Load()
		close(reader.open)
		firstErr, secondErr := <-results, <-results

		assert.Equal(t, int32(1), reachedWhileFirstRuns)
		require.NoError(t, firstErr)
		require.NoError(t, secondErr)
		assert.Equal(t, int32(2), reader.reached.Load())
	})
}
