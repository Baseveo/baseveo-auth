//go:build integration

package postgres_test

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/baseveo/baseveo-auth/internal/account"
	"github.com/baseveo/baseveo-auth/internal/encryption"
	"github.com/baseveo/baseveo-auth/internal/postgres"
)

const (
	firstFactorID  = "00000000-0000-4000-8000-000000000001"
	secondFactorID = "00000000-0000-4000-8000-000000000002"
)

func createFactor(t *testing.T, store *postgres.Store, userID, factorID, friendlyName string) account.Factor {
	t.Helper()
	factor, err := store.CreateFactor(t.Context(), account.NewFactor{
		ID: factorID, UserID: userID, FriendlyName: friendlyName, SealedSecret: []byte("sealed"), KeyID: encryption.LegacyKeyID, CreatedAt: now,
	}, 10)
	require.NoError(t, err)
	return factor
}

// matchStep is a code check that accepts the code of step.
func matchStep(step int64) account.CodeCheck {
	return func(account.StoredFactor) (int64, bool, error) { return step, true, nil }
}

func noMatch(account.StoredFactor) (int64, bool, error) { return 0, false, nil }

func TestAUserIsReadWithTheirFactors(t *testing.T) {
	store := newStore(t)
	user, _ := createUserWithSession(t, store)
	createFactor(t, store, user.ID, firstFactorID, "Phone")

	found, err := store.FindUserByID(t.Context(), user.ID)

	require.NoError(t, err)
	require.Len(t, found.Factors, 1)
	assert.Equal(t, account.Factor{
		ID: firstFactorID, FriendlyName: "Phone", Type: "totp", Status: account.FactorUnverified,
		CreatedAt: found.Factors[0].CreatedAt, UpdatedAt: found.Factors[0].UpdatedAt,
	}, found.Factors[0])
	assert.True(t, now.Equal(found.Factors[0].CreatedAt))
}

func TestANewEnrolmentReplacesTheUnverifiedFactor(t *testing.T) {
	store := newStore(t)
	user, _ := createUserWithSession(t, store)
	createFactor(t, store, user.ID, firstFactorID, "Phone")

	createFactor(t, store, user.ID, secondFactorID, "Phone")

	_, err := store.FindFactor(t.Context(), user.ID, firstFactorID)
	assert.ErrorIs(t, err, account.ErrFactorNotFound)
}

func TestFriendlyNamesAreUniqueAmongAUsersFactors(t *testing.T) {
	store := newStore(t)
	user, sessionID := createUserWithSession(t, store)
	createFactor(t, store, user.ID, firstFactorID, "Phone")
	challenge, err := store.CreateChallenge(t.Context(), account.NewChallenge{FactorID: firstFactorID, SessionID: sessionID, CreatedAt: now, ExpiresAt: now.Add(time.Minute)})
	require.NoError(t, err)
	_, err = store.VerifyChallenge(t.Context(), account.ChallengeAttempt{UserID: user.ID, FactorID: firstFactorID, ChallengeID: challenge.ID, SessionID: sessionID, At: now}, 5, factorLimit, matchStep(1))
	require.NoError(t, err)

	_, err = store.CreateFactor(t.Context(), account.NewFactor{ID: secondFactorID, UserID: user.ID, FriendlyName: "Phone", SealedSecret: []byte("sealed"), KeyID: encryption.LegacyKeyID, CreatedAt: now}, 10)

	assert.ErrorIs(t, err, account.ErrFactorNameTaken)
}

func TestAUserCannotEnrolMoreThanTheMaximum(t *testing.T) {
	store := newStore(t)
	user, _ := createUserWithSession(t, store)
	createFactor(t, store, user.ID, firstFactorID, "")

	_, err := store.CreateFactor(t.Context(), account.NewFactor{ID: secondFactorID, UserID: user.ID, SealedSecret: []byte("sealed"), KeyID: encryption.LegacyKeyID, CreatedAt: now}, 0)

	assert.ErrorIs(t, err, account.ErrTooManyFactors)
}

func TestARightCodeVerifiesTheFactorAndRecordsItsStep(t *testing.T) {
	store := newStore(t)
	user, sessionID := createUserWithSession(t, store)
	createFactor(t, store, user.ID, firstFactorID, "Phone")
	challenge, err := store.CreateChallenge(t.Context(), account.NewChallenge{FactorID: firstFactorID, SessionID: sessionID, CreatedAt: now, ExpiresAt: now.Add(time.Minute)})
	require.NoError(t, err)
	later := now.Add(time.Second)

	verified, err := store.VerifyChallenge(t.Context(), account.ChallengeAttempt{UserID: user.ID, FactorID: firstFactorID, ChallengeID: challenge.ID, SessionID: sessionID, At: later}, 5, factorLimit, matchStep(42))

	require.NoError(t, err)
	assert.Equal(t, account.FactorVerified, verified.Status)
	assert.True(t, later.Equal(verified.UpdatedAt))
	stored, err := store.FindFactor(t.Context(), user.ID, firstFactorID)
	require.NoError(t, err)
	assert.Equal(t, int64(42), stored.LastUsedStep)
}

func TestAChallengeIsUsedOnce(t *testing.T) {
	store := newStore(t)
	user, sessionID := createUserWithSession(t, store)
	createFactor(t, store, user.ID, firstFactorID, "Phone")
	challenge, err := store.CreateChallenge(t.Context(), account.NewChallenge{FactorID: firstFactorID, SessionID: sessionID, CreatedAt: now, ExpiresAt: now.Add(time.Minute)})
	require.NoError(t, err)
	attempt := account.ChallengeAttempt{UserID: user.ID, FactorID: firstFactorID, ChallengeID: challenge.ID, SessionID: sessionID, At: now}
	_, err = store.VerifyChallenge(t.Context(), attempt, 5, factorLimit, matchStep(1))
	require.NoError(t, err)

	_, err = store.VerifyChallenge(t.Context(), attempt, 5, factorLimit, matchStep(2))

	assert.ErrorIs(t, err, account.ErrChallengeUsed)
}

func TestWrongCodesAreCountedUntilTheChallengeIsExhausted(t *testing.T) {
	store := newStore(t)
	user, sessionID := createUserWithSession(t, store)
	createFactor(t, store, user.ID, firstFactorID, "Phone")
	challenge, err := store.CreateChallenge(t.Context(), account.NewChallenge{FactorID: firstFactorID, SessionID: sessionID, CreatedAt: now, ExpiresAt: now.Add(time.Minute)})
	require.NoError(t, err)
	attempt := account.ChallengeAttempt{UserID: user.ID, FactorID: firstFactorID, ChallengeID: challenge.ID, SessionID: sessionID, At: now}
	_, firstErr := store.VerifyChallenge(t.Context(), attempt, 2, factorLimit, noMatch)
	_, secondErr := store.VerifyChallenge(t.Context(), attempt, 2, factorLimit, noMatch)

	_, err = store.VerifyChallenge(t.Context(), attempt, 2, factorLimit, matchStep(1))

	require.ErrorIs(t, firstErr, account.ErrWrongTOTPCode)
	require.ErrorIs(t, secondErr, account.ErrWrongTOTPCode)
	assert.ErrorIs(t, err, account.ErrChallengeExhausted)
}

func TestAnExpiredChallengeIsRefused(t *testing.T) {
	store := newStore(t)
	user, sessionID := createUserWithSession(t, store)
	createFactor(t, store, user.ID, firstFactorID, "Phone")
	challenge, err := store.CreateChallenge(t.Context(), account.NewChallenge{FactorID: firstFactorID, SessionID: sessionID, CreatedAt: now, ExpiresAt: now.Add(time.Minute)})
	require.NoError(t, err)

	_, err = store.VerifyChallenge(t.Context(), account.ChallengeAttempt{UserID: user.ID, FactorID: firstFactorID, ChallengeID: challenge.ID, SessionID: sessionID, At: now.Add(time.Minute)}, 5, factorLimit, matchStep(1))

	assert.ErrorIs(t, err, account.ErrChallengeExpired)
}

func TestAChallengeOfAnotherSessionIsUnknown(t *testing.T) {
	store := newStore(t)
	user, sessionID := createUserWithSession(t, store)
	otherSessionID := startSession(t, store, user.ID)
	createFactor(t, store, user.ID, firstFactorID, "Phone")
	challenge, err := store.CreateChallenge(t.Context(), account.NewChallenge{FactorID: firstFactorID, SessionID: sessionID, CreatedAt: now, ExpiresAt: now.Add(time.Minute)})
	require.NoError(t, err)

	_, err = store.VerifyChallenge(t.Context(), account.ChallengeAttempt{UserID: user.ID, FactorID: firstFactorID, ChallengeID: challenge.ID, SessionID: otherSessionID, At: now}, 5, factorLimit, matchStep(1))

	assert.ErrorIs(t, err, account.ErrUnknownChallenge)
}

func TestAnInvalidChallengeIDIsUnknown(t *testing.T) {
	store := newStore(t)
	user, sessionID := createUserWithSession(t, store)
	createFactor(t, store, user.ID, firstFactorID, "Phone")

	_, err := store.VerifyChallenge(t.Context(), account.ChallengeAttempt{UserID: user.ID, FactorID: firstFactorID, ChallengeID: "nope", SessionID: sessionID, At: now}, 5, factorLimit, matchStep(1))

	assert.ErrorIs(t, err, account.ErrUnknownChallenge)
}

func TestElevatingASessionRaisesItsLevelAndAddsTheMethod(t *testing.T) {
	store := newStore(t)
	_, sessionID := createUserWithSession(t, store)
	later := now.Add(time.Minute)

	session, err := store.ElevateSession(t.Context(), sessionID, account.AuthenticationMethod{Method: account.MethodTOTP, Timestamp: later})

	require.NoError(t, err)
	assert.Equal(t, account.Session{ID: sessionID, AAL: account.AAL2, Methods: []account.AuthenticationMethod{
		{Method: account.MethodPassword, Timestamp: now}, {Method: account.MethodTOTP, Timestamp: later},
	}}, session)
}

func TestARevokedSessionCannotBeElevated(t *testing.T) {
	store := newStore(t)
	_, sessionID := createUserWithSession(t, store)
	require.NoError(t, store.RevokeSession(t.Context(), sessionID, now))

	_, err := store.ElevateSession(t.Context(), sessionID, account.AuthenticationMethod{Method: account.MethodTOTP, Timestamp: now})

	assert.ErrorIs(t, err, account.ErrSessionNotFound)
}

func TestDeletingAFactorOfAnotherUserFails(t *testing.T) {
	store := newStore(t)
	user, _ := createUserWithSession(t, store)
	createFactor(t, store, user.ID, firstFactorID, "Phone")
	other, err := store.CreateUser(t.Context(), account.NewUser{Email: "bob@example.com", CreatedAt: now, Provider: account.EmailProvider})
	require.NoError(t, err)

	err = store.DeleteFactor(t.Context(), other.ID, firstFactorID)

	assert.ErrorIs(t, err, account.ErrFactorNotFound)
}

func TestAnonymousUsersHaveNoAddress(t *testing.T) {
	store := newStore(t)

	user, err := store.CreateUser(t.Context(), account.NewUser{CreatedAt: now, Provider: "anonymous", IsAnonymous: true})

	require.NoError(t, err)
	assert.Empty(t, user.Email)
	assert.True(t, user.IsAnonymous)
}

func TestSeveralAnonymousUsersCanExist(t *testing.T) {
	store := newStore(t)
	_, err := store.CreateUser(t.Context(), account.NewUser{CreatedAt: now, Provider: "anonymous", IsAnonymous: true})
	require.NoError(t, err)

	_, err = store.CreateUser(t.Context(), account.NewUser{CreatedAt: now, Provider: "anonymous", IsAnonymous: true})

	assert.NoError(t, err)
}

func TestOnlyAnonymousUsersMayLackAnAddress(t *testing.T) {
	store := newStore(t)

	_, err := store.CreateUser(t.Context(), account.NewUser{CreatedAt: now, Provider: account.EmailProvider})

	assert.Error(t, err)
}

func TestUsersCanBeListedByAnonymity(t *testing.T) {
	store := newStore(t)
	createUserWithSession(t, store)
	anonymous, err := store.CreateUser(t.Context(), account.NewUser{CreatedAt: now, Provider: "anonymous", IsAnonymous: true})
	require.NoError(t, err)
	yes, no := true, false

	anonymousPage, anonymousErr := store.ListUsers(t.Context(), account.UserQuery{Anonymous: &yes, Limit: 10})
	regularPage, regularErr := store.ListUsers(t.Context(), account.UserQuery{Anonymous: &no, Limit: 10})

	require.NoError(t, anonymousErr)
	require.NoError(t, regularErr)
	assert.Equal(t, 1, anonymousPage.Total)
	assert.Equal(t, anonymous.ID, anonymousPage.Users[0].ID)
	assert.Equal(t, 1, regularPage.Total)
	assert.Equal(t, "alice@example.com", regularPage.Users[0].Email)
}

func TestConvertingAnAnonymousUserSetsTheirAddress(t *testing.T) {
	store := newStore(t)
	anonymous, err := store.CreateUser(t.Context(), account.NewUser{CreatedAt: now, Provider: "anonymous", IsAnonymous: true})
	require.NoError(t, err)

	converted, err := store.UpdateUser(t.Context(), anonymous.ID, func(stored *account.StoredUser) error {
		stored.Email, stored.IsAnonymous = "alice@example.com", false
		return nil
	}, now)

	require.NoError(t, err)
	assert.Equal(t, "alice@example.com", converted.Email)
	assert.False(t, converted.IsAnonymous)
}

func TestAFactorKeepsTheIDOfTheKeyThatSealedIt(t *testing.T) {
	store := newStore(t)
	user, _ := createUserWithSession(t, store)
	_, err := store.CreateFactor(t.Context(), account.NewFactor{
		ID: firstFactorID, UserID: user.ID, SealedSecret: []byte("sealed"), KeyID: "2027", CreatedAt: now,
	}, 10)
	require.NoError(t, err)

	factor, err := store.FindFactor(t.Context(), user.ID, firstFactorID)

	require.NoError(t, err)
	assert.Equal(t, "2027", factor.KeyID)
}

func TestTheStoreRefusesAFactorWithoutAKeyID(t *testing.T) {
	store := newStore(t)
	user, _ := createUserWithSession(t, store)

	_, err := store.CreateFactor(t.Context(), account.NewFactor{
		ID: firstFactorID, UserID: user.ID, SealedSecret: []byte("sealed"), CreatedAt: now,
	}, 10)

	require.ErrorContains(t, err, "mfa_factors_key_id_check")
}
