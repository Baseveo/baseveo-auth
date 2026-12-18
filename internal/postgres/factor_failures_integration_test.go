//go:build integration

package postgres_test

import (
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/baseveo/baseveo-auth/internal/account"
	"github.com/baseveo/baseveo-auth/internal/encryption"
	"github.com/baseveo/baseveo-auth/internal/postgres"
)

// factorLimit is the per-user limit on wrong second factor and recovery codes, as the service
// passes it.
var factorLimit = account.FailureLimit{Maximum: 10, Window: 15 * time.Minute}

// failFactorCodes sends count wrong TOTP codes for the user's factor, one per second from at
// onwards, opening a new challenge every five codes.
func failFactorCodes(t *testing.T, store *postgres.Store, userID, sessionID string, at time.Time, count int) {
	t.Helper()
	var challengeID string
	for attempt := range count {
		attemptAt := at.Add(time.Duration(attempt) * time.Second)
		if attempt%5 == 0 {
			challenge, err := store.CreateChallenge(t.Context(), account.NewChallenge{FactorID: firstFactorID, SessionID: sessionID, CreatedAt: attemptAt, ExpiresAt: attemptAt.Add(5 * time.Minute)})
			require.NoError(t, err)
			challengeID = challenge.ID
		}
		_, err := store.VerifyChallenge(t.Context(), account.ChallengeAttempt{UserID: userID, FactorID: firstFactorID, ChallengeID: challengeID, SessionID: sessionID, At: attemptAt}, 5, factorLimit, noMatch)
		require.ErrorIs(t, err, account.ErrWrongTOTPCode)
	}
}

func verifyWithNewChallenge(t *testing.T, store *postgres.Store, userID, sessionID string, at time.Time) error {
	t.Helper()
	challenge, err := store.CreateChallenge(t.Context(), account.NewChallenge{FactorID: firstFactorID, SessionID: sessionID, CreatedAt: at, ExpiresAt: at.Add(5 * time.Minute)})
	require.NoError(t, err)
	_, err = store.VerifyChallenge(t.Context(), account.ChallengeAttempt{UserID: userID, FactorID: firstFactorID, ChallengeID: challenge.ID, SessionID: sessionID, At: at}, 5, factorLimit, matchStep(99))
	return err
}

func TestARightFactorCodeIsRefusedAfterTenWrongOnesInTheStore(t *testing.T) {
	store := newStore(t)
	user, sessionID := createUserWithSession(t, store)
	createVerifiedFactor(t, store, user.ID, sessionID, firstFactorID, "Phone")
	failFactorCodes(t, store, user.ID, sessionID, now, 10)

	err := verifyWithNewChallenge(t, store, user.ID, sessionID, now.Add(time.Minute))

	var limitError *account.AttemptLimitError
	require.ErrorAs(t, err, &limitError)
	assert.Equal(t, 14*time.Minute, limitError.RetryAfter)
}

func TestWrongRecoveryCodesCountTowardsTheFactorLimit(t *testing.T) {
	store := newStore(t)
	user, sessionID := createUserWithSession(t, store)
	createVerifiedFactor(t, store, user.ID, sessionID, firstFactorID, "Phone")
	require.NoError(t, store.ReplaceRecoveryCodes(t.Context(), user.ID, encryption.LegacyKeyID, recoveryDigests, now))
	failFactorCodes(t, store, user.ID, sessionID, now, 5)
	for range 5 {
		require.ErrorIs(t, store.UseRecoveryCode(t.Context(), user.ID, legacyDigest("unknown"), now, factorLimit), account.ErrWrongRecoveryCode)
	}

	err := store.UseRecoveryCode(t.Context(), user.ID, legacyDigest("digest-1"), now, factorLimit)

	assert.ErrorIs(t, err, account.ErrTooManyFactorAttempts)
}

func TestWrongFactorCodesOlderThanTheWindowNoLongerCount(t *testing.T) {
	store := newStore(t)
	user, sessionID := createUserWithSession(t, store)
	createVerifiedFactor(t, store, user.ID, sessionID, firstFactorID, "Phone")
	failFactorCodes(t, store, user.ID, sessionID, now, 10)

	err := verifyWithNewChallenge(t, store, user.ID, sessionID, now.Add(16*time.Minute))

	require.NoError(t, err)
}

func TestARightFactorCodeClearsTheWrongOnes(t *testing.T) {
	store := newStore(t)
	user, sessionID := createUserWithSession(t, store)
	createVerifiedFactor(t, store, user.ID, sessionID, firstFactorID, "Phone")
	require.NoError(t, store.ReplaceRecoveryCodes(t.Context(), user.ID, encryption.LegacyKeyID, recoveryDigests, now))
	failFactorCodes(t, store, user.ID, sessionID, now, 9)
	require.NoError(t, store.UseRecoveryCode(t.Context(), user.ID, legacyDigest("digest-1"), now.Add(time.Minute), factorLimit))
	failFactorCodes(t, store, user.ID, sessionID, now.Add(2*time.Minute), 9)

	err := verifyWithNewChallenge(t, store, user.ID, sessionID, now.Add(3*time.Minute))

	require.NoError(t, err)
}

func TestConcurrentWrongRecoveryCodesNeverPassTheFactorLimit(t *testing.T) {
	store := newStore(t)
	user, sessionID := createUserWithSession(t, store)
	createVerifiedFactor(t, store, user.ID, sessionID, firstFactorID, "Phone")
	failFactorCodes(t, store, user.ID, sessionID, now, 5)

	var (
		group   sync.WaitGroup
		mutex   sync.Mutex
		checked int
	)
	for range 20 {
		group.Go(func() {
			err := store.UseRecoveryCode(t.Context(), user.ID, legacyDigest("unknown"), now, factorLimit)
			if !errors.Is(err, account.ErrTooManyFactorAttempts) {
				mutex.Lock()
				checked++
				mutex.Unlock()
			}
		})
	}
	group.Wait()

	assert.Equal(t, 5, checked)
}
