//go:build integration

package postgres_test

import (
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/baseveo/baseveo-auth/internal/account"
	"github.com/baseveo/baseveo-auth/internal/encryption"
	"github.com/baseveo/baseveo-auth/internal/postgres"
)

var recoveryDigests = [][]byte{[]byte("digest-1"), []byte("digest-2"), []byte("digest-3")}

// legacyDigest is a code as the legacy key alone digests it.
func legacyDigest(digest string) []encryption.KeyedDigest {
	return []encryption.KeyedDigest{{KeyID: encryption.LegacyKeyID, Digest: []byte(digest)}}
}

func TestARecoveryCodeMatchesOnlyUnderTheKeyThatStoredIt(t *testing.T) {
	store := newStore(t)
	user, sessionID := createUserWithSession(t, store)
	createVerifiedFactor(t, store, user.ID, sessionID, firstFactorID, "Phone")
	require.NoError(t, store.ReplaceRecoveryCodes(t.Context(), user.ID, "2027", recoveryDigests, now))

	underAnotherKey := store.UseRecoveryCode(t.Context(), user.ID, legacyDigest("digest-1"), now, factorLimit)
	underItsKey := store.UseRecoveryCode(t.Context(), user.ID, []encryption.KeyedDigest{
		{KeyID: encryption.LegacyKeyID, Digest: []byte("digest-9")},
		{KeyID: "2027", Digest: []byte("digest-1")},
	}, now, factorLimit)

	require.ErrorIs(t, underAnotherKey, account.ErrWrongRecoveryCode)
	require.NoError(t, underItsKey)
}

// createVerifiedFactor enrols a factor and verifies it with a first code.
func createVerifiedFactor(t *testing.T, store *postgres.Store, userID, sessionID, factorID, friendlyName string) {
	t.Helper()
	createFactor(t, store, userID, factorID, friendlyName)
	challenge, err := store.CreateChallenge(t.Context(), account.NewChallenge{FactorID: factorID, SessionID: sessionID, CreatedAt: now, ExpiresAt: now.Add(time.Minute)})
	require.NoError(t, err)
	_, err = store.VerifyChallenge(t.Context(), account.ChallengeAttempt{UserID: userID, FactorID: factorID, ChallengeID: challenge.ID, SessionID: sessionID, At: now}, 5, factorLimit, matchStep(1))
	require.NoError(t, err)
}

func TestRecoveryCodesNeedAVerifiedFactorInTheStore(t *testing.T) {
	store := newStore(t)
	user, _ := createUserWithSession(t, store)
	createFactor(t, store, user.ID, firstFactorID, "Phone")

	err := store.ReplaceRecoveryCodes(t.Context(), user.ID, encryption.LegacyKeyID, recoveryDigests, now)

	assert.ErrorIs(t, err, account.ErrNoVerifiedFactor)
}

func TestStoredRecoveryCodesAreCountedAndUsedOnce(t *testing.T) {
	store := newStore(t)
	user, sessionID := createUserWithSession(t, store)
	createVerifiedFactor(t, store, user.ID, sessionID, firstFactorID, "Phone")
	require.NoError(t, store.ReplaceRecoveryCodes(t.Context(), user.ID, encryption.LegacyKeyID, recoveryDigests, now))

	require.NoError(t, store.UseRecoveryCode(t.Context(), user.ID, legacyDigest("digest-2"), now, factorLimit))
	again := store.UseRecoveryCode(t.Context(), user.ID, legacyDigest("digest-2"), now, factorLimit)
	codes, err := store.DescribeRecoveryCodes(t.Context(), user.ID)

	require.ErrorIs(t, again, account.ErrWrongRecoveryCode)
	require.NoError(t, err)
	assert.Equal(t, 2, codes.Remaining)
	assert.True(t, now.Equal(codes.CreatedAt))
}

func TestReplacingRecoveryCodesRemovesThePreviousOnes(t *testing.T) {
	store := newStore(t)
	user, sessionID := createUserWithSession(t, store)
	createVerifiedFactor(t, store, user.ID, sessionID, firstFactorID, "Phone")
	require.NoError(t, store.ReplaceRecoveryCodes(t.Context(), user.ID, encryption.LegacyKeyID, recoveryDigests, now))

	require.NoError(t, store.ReplaceRecoveryCodes(t.Context(), user.ID, encryption.LegacyKeyID, [][]byte{[]byte("digest-4")}, now.Add(time.Hour)))

	require.ErrorIs(t, store.UseRecoveryCode(t.Context(), user.ID, legacyDigest("digest-1"), now, factorLimit), account.ErrWrongRecoveryCode)
	codes, err := store.DescribeRecoveryCodes(t.Context(), user.ID)
	require.NoError(t, err)
	assert.Equal(t, 1, codes.Remaining)
	assert.True(t, now.Add(time.Hour).Equal(codes.CreatedAt))
}

func TestAUserWithoutRecoveryCodesHasNone(t *testing.T) {
	store := newStore(t)
	user, _ := createUserWithSession(t, store)

	codes, err := store.DescribeRecoveryCodes(t.Context(), user.ID)

	require.NoError(t, err)
	assert.Equal(t, account.RecoveryCodes{}, codes)
}

func TestARecoveryCodeUsedConcurrentlyWorksOnce(t *testing.T) {
	store := newStore(t)
	user, sessionID := createUserWithSession(t, store)
	createVerifiedFactor(t, store, user.ID, sessionID, firstFactorID, "Phone")
	require.NoError(t, store.ReplaceRecoveryCodes(t.Context(), user.ID, encryption.LegacyKeyID, recoveryDigests, now))

	var (
		group     sync.WaitGroup
		mutex     sync.Mutex
		successes int
	)
	for range 5 {
		group.Go(func() {
			if store.UseRecoveryCode(t.Context(), user.ID, legacyDigest("digest-1"), now, factorLimit) == nil {
				mutex.Lock()
				successes++
				mutex.Unlock()
			}
		})
	}
	group.Wait()

	assert.Equal(t, 1, successes)
}

func TestDeletingTheLastVerifiedFactorDeletesTheRecoveryCodes(t *testing.T) {
	store := newStore(t)
	user, sessionID := createUserWithSession(t, store)
	createVerifiedFactor(t, store, user.ID, sessionID, firstFactorID, "Phone")
	createFactor(t, store, user.ID, secondFactorID, "Tablet")
	require.NoError(t, store.ReplaceRecoveryCodes(t.Context(), user.ID, encryption.LegacyKeyID, recoveryDigests, now))

	require.NoError(t, store.DeleteFactor(t.Context(), user.ID, firstFactorID))

	codes, err := store.DescribeRecoveryCodes(t.Context(), user.ID)
	require.NoError(t, err)
	assert.Equal(t, account.RecoveryCodes{}, codes)
}

func TestDeletingAnotherFactorKeepsTheRecoveryCodes(t *testing.T) {
	store := newStore(t)
	user, sessionID := createUserWithSession(t, store)
	createVerifiedFactor(t, store, user.ID, sessionID, firstFactorID, "Phone")
	createVerifiedFactor(t, store, user.ID, sessionID, secondFactorID, "Tablet")
	require.NoError(t, store.ReplaceRecoveryCodes(t.Context(), user.ID, encryption.LegacyKeyID, recoveryDigests, now))

	require.NoError(t, store.DeleteFactor(t.Context(), user.ID, secondFactorID))

	codes, err := store.DescribeRecoveryCodes(t.Context(), user.ID)
	require.NoError(t, err)
	assert.Equal(t, 3, codes.Remaining)
}

func TestDeletingAFactorOfAnInvalidUserIDIsNotFound(t *testing.T) {
	store := newStore(t)

	err := store.DeleteFactor(t.Context(), "not-a-uuid", firstFactorID)

	assert.ErrorIs(t, err, account.ErrFactorNotFound)
}

func TestDeletingEveryFactorDeletesTheRecoveryCodes(t *testing.T) {
	store := newStore(t)
	user, sessionID := createUserWithSession(t, store)
	createVerifiedFactor(t, store, user.ID, sessionID, firstFactorID, "Phone")
	require.NoError(t, store.ReplaceRecoveryCodes(t.Context(), user.ID, encryption.LegacyKeyID, recoveryDigests, now))

	require.NoError(t, store.DeleteFactors(t.Context(), user.ID))

	codes, err := store.DescribeRecoveryCodes(t.Context(), user.ID)
	require.NoError(t, err)
	assert.Equal(t, account.RecoveryCodes{}, codes)
}
