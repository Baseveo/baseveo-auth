//go:build integration

package postgres_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"log/slog"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/baseveo/baseveo-auth/internal/account"
	"github.com/baseveo/baseveo-auth/internal/encryption"
	"github.com/baseveo/baseveo-auth/internal/mfakeys"
	"github.com/baseveo/baseveo-auth/internal/postgres"
)

func mfaKeyring(t *testing.T, writerID string, fills map[string]byte) *encryption.Keyring {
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

var (
	legacyOnly = map[string]byte{encryption.LegacyKeyID: 1}
	bothKeys   = map[string]byte{encryption.LegacyKeyID: 1, "2027": 2}
)

// enrolledFactor is a verified factor whose secret is "secret-<index>", and the session that can
// open challenges for it.
type enrolledFactor struct {
	userID, sessionID, factorID string
	secret                      []byte
}

// enrolFactors creates count users, each with a verified factor sealed under keyring.
func enrolFactors(t *testing.T, store *postgres.Store, keyring *encryption.Keyring, count int) []enrolledFactor {
	t.Helper()
	factors := make([]enrolledFactor, 0, count)
	for index := range count {
		user, err := store.CreateUser(t.Context(), account.NewUser{Email: fmt.Sprintf("user%d@example.com", index), PasswordHash: "hash", CreatedAt: now})
		require.NoError(t, err)
		session, err := store.StartSession(t.Context(), account.NewSession{UserID: user.ID, CreatedAt: now, Method: account.MethodPassword})
		require.NoError(t, err)
		factorID := fmt.Sprintf("00000000-0000-4000-8000-%012d", index+1)
		secret := []byte(fmt.Sprintf("secret-%d", index))
		sealed, keyID, err := keyring.Seal(rand.Reader, secret, []byte(factorID))
		require.NoError(t, err)
		_, err = store.CreateFactor(t.Context(), account.NewFactor{ID: factorID, UserID: user.ID, SealedSecret: sealed, KeyID: keyID, CreatedAt: now}, 10)
		require.NoError(t, err)
		factor := enrolledFactor{userID: user.ID, sessionID: session.ID, factorID: factorID, secret: secret}
		require.NoError(t, verifyWith(t.Context(), store, keyring, factor, 1))
		factors = append(factors, factor)
	}
	return factors
}

// verifyWith checks a code for the factor as the service does: it opens the stored secret with
// keyring, and accepts step when the secret is the enrolled one.
func verifyWith(ctx context.Context, store *postgres.Store, keyring *encryption.Keyring, factor enrolledFactor, step int64) error {
	challenge, err := store.CreateChallenge(ctx, account.NewChallenge{FactorID: factor.factorID, SessionID: factor.sessionID, CreatedAt: now, ExpiresAt: now.Add(time.Minute)})
	if err != nil {
		return err
	}
	_, err = store.VerifyChallenge(ctx, account.ChallengeAttempt{
		UserID: factor.userID, FactorID: factor.factorID, ChallengeID: challenge.ID, SessionID: factor.sessionID, At: now,
	}, 5, factorLimit, func(stored account.StoredFactor) (int64, bool, error) {
		secret, err := keyring.Open(stored.SealedSecret, []byte(stored.ID))
		if err != nil {
			return 0, false, err
		}
		return step, bytes.Equal(secret, factor.secret), nil
	})
	return err
}

// stoppingStore cancels the rotation once stopAfter factors were resealed, as a stop signal would.
type stoppingStore struct {
	*postgres.Store
	stopAfter int
	resealed  int
	cancel    context.CancelFunc
}

func (store *stoppingStore) ResealFactor(ctx context.Context, id string, previous, sealed []byte, keyID string) (bool, error) {
	resealed, err := store.Store.ResealFactor(ctx, id, previous, sealed, keyID)
	if resealed {
		store.resealed++
		if store.resealed == store.stopAfter {
			store.cancel()
		}
	}
	return resealed, err
}

func usageOf(t *testing.T, store mfakeys.Store) []mfakeys.Usage {
	t.Helper()
	usage, err := mfakeys.Status(t.Context(), store)
	require.NoError(t, err)
	return usage
}

func TestKeyUsageCountsFactorsAndUnusedRecoveryCodesPerKey(t *testing.T) {
	store := newStore(t)
	factors := enrolFactors(t, store, mfaKeyring(t, encryption.LegacyKeyID, legacyOnly), 2)
	require.NoError(t, store.ReplaceRecoveryCodes(t.Context(), factors[0].userID, encryption.LegacyKeyID, recoveryDigests, now))
	require.NoError(t, store.UseRecoveryCode(t.Context(), factors[0].userID, legacyDigest("digest-1"), now, factorLimit))
	require.NoError(t, store.ReplaceRecoveryCodes(t.Context(), factors[1].userID, "2027", recoveryDigests, now))

	usage := usageOf(t, store)

	assert.Equal(t, []mfakeys.Usage{
		{KeyID: "2027", RecoveryCodes: 3},
		{KeyID: encryption.LegacyKeyID, Factors: 2, RecoveryCodes: 2},
	}, usage)
}

func TestAFactorWrittenByAnOlderInstanceCountsUnderTheLegacyKey(t *testing.T) {
	store, pool := newStoreAndPool(t)
	user, _ := createUserWithSession(t, store)

	// An instance from before key IDs does not know the column.
	_, err := pool.Exec(t.Context(), `
		INSERT INTO auth.mfa_factors (id, user_id, factor_type, status, sealed_secret, created_at, updated_at)
		VALUES ($1::uuid, $2::uuid, 'totp', 'verified', '\x01', $3, $3)`, firstFactorID, user.ID, now)

	require.NoError(t, err)
	assert.Equal(t, []mfakeys.Usage{{KeyID: encryption.LegacyKeyID, Factors: 1}}, usageOf(t, store))
}

func TestAStoppedRotationResumesAndEveryFactorStillVerifies(t *testing.T) {
	store := newStore(t)
	factors := enrolFactors(t, store, mfaKeyring(t, encryption.LegacyKeyID, legacyOnly), 7)
	rotating := mfaKeyring(t, "2027", bothKeys)
	ctx, cancel := context.WithCancel(t.Context())
	stopping := &stoppingStore{Store: store, stopAfter: 3, cancel: cancel}

	stopped, stopError := mfakeys.Rotate(ctx, stopping, rotating, rand.Reader, 3, slog.New(slog.DiscardHandler))
	usageAfterStop := usageOf(t, store)
	resumed, err := mfakeys.Rotate(t.Context(), store, rotating, rand.Reader, 3, slog.New(slog.DiscardHandler))

	require.ErrorIs(t, stopError, context.Canceled)
	require.NoError(t, err)
	assert.Equal(t, mfakeys.Report{Resealed: 3}, stopped)
	assert.Equal(t, []mfakeys.Usage{{KeyID: "2027", Factors: 3}, {KeyID: encryption.LegacyKeyID, Factors: 4}}, usageAfterStop)
	assert.Equal(t, mfakeys.Report{Resealed: 4}, resumed)
	assert.Equal(t, []mfakeys.Usage{{KeyID: "2027", Factors: 7}}, usageOf(t, store))
	onlyNewKey := mfaKeyring(t, "2027", map[string]byte{"2027": 2})
	require.NoError(t, mfakeys.Check(t.Context(), store, onlyNewKey))
	for _, factor := range factors {
		require.NoError(t, verifyWith(t.Context(), store, onlyNewKey, factor, 2))
	}
}

func TestVerificationsDuringTheRotationAllSucceed(t *testing.T) {
	store := newStore(t)
	factors := enrolFactors(t, store, mfaKeyring(t, encryption.LegacyKeyID, legacyOnly), 30)
	rotating := mfaKeyring(t, "2027", bothKeys)
	var (
		waitGroup sync.WaitGroup
		mutex     sync.Mutex
		failures  []error
	)

	for _, factor := range factors {
		waitGroup.Go(func() {
			if err := verifyWith(t.Context(), store, rotating, factor, 2); err != nil {
				mutex.Lock()
				failures = append(failures, err)
				mutex.Unlock()
			}
		})
	}
	report, err := mfakeys.Rotate(t.Context(), store, rotating, rand.Reader, 4, slog.New(slog.DiscardHandler))
	waitGroup.Wait()

	require.NoError(t, err)
	assert.Empty(t, failures)
	assert.Equal(t, 30, report.Resealed+report.Changed)
	// A factor left by a concurrent change is resealed by the next run.
	_, err = mfakeys.Rotate(t.Context(), store, rotating, rand.Reader, 4, slog.New(slog.DiscardHandler))
	require.NoError(t, err)
	assert.Equal(t, []mfakeys.Usage{{KeyID: "2027", Factors: 30}}, usageOf(t, store))
}

func TestARestoredLegacyBackupNeedsTheLegacyKeyAgain(t *testing.T) {
	store, pool := newStoreAndPool(t)
	factors := enrolFactors(t, store, mfaKeyring(t, encryption.LegacyKeyID, legacyOnly), 1)
	var backup []byte
	require.NoError(t, pool.QueryRow(t.Context(), `SELECT sealed_secret FROM auth.mfa_factors`).Scan(&backup))
	rotating := mfaKeyring(t, "2027", bothKeys)
	_, err := mfakeys.Rotate(t.Context(), store, rotating, rand.Reader, 10, slog.New(slog.DiscardHandler))
	require.NoError(t, err)

	// The backup taken before the rotation is restored.
	_, err = pool.Exec(t.Context(), `UPDATE auth.mfa_factors SET sealed_secret = $1, key_id = 'legacy'`, backup)
	require.NoError(t, err)

	withoutLegacy := mfakeys.Check(t.Context(), store, mfaKeyring(t, "2027", map[string]byte{"2027": 2}))
	require.ErrorIs(t, withoutLegacy, mfakeys.ErrMissingKey)
	require.ErrorContains(t, withoutLegacy, "legacy: 1 factors, 0 recovery codes")
	require.NoError(t, mfakeys.Check(t.Context(), store, rotating))
	require.NoError(t, verifyWith(t.Context(), store, rotating, factors[0], 2))
}
