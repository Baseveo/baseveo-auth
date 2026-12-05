//go:build integration

package postgres_test

import (
	"crypto/sha256"
	"math/rand/v2"
	"os"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/baseveo/baseveo-auth/internal/accesstoken"
	"github.com/baseveo/baseveo-auth/internal/account"
	"github.com/baseveo/baseveo-auth/internal/password"
	"github.com/baseveo/baseveo-auth/internal/postgres"
)

// These tests need a disposable database: they drop and recreate the auth schema.
const databaseURLVariable = "BASEVEO_AUTH_TEST_DATABASE_URL"

var now = time.Date(2026, time.December, 4, 10, 0, 0, 0, time.UTC)

func newStore(t *testing.T) *postgres.Store {
	t.Helper()
	databaseURL := os.Getenv(databaseURLVariable)
	if databaseURL == "" {
		t.Skipf("%s is not set", databaseURLVariable)
	}

	pool, err := pgxpool.New(t.Context(), databaseURL)
	require.NoError(t, err)
	t.Cleanup(pool.Close)

	_, err = pool.Exec(t.Context(), "DROP SCHEMA IF EXISTS auth CASCADE")
	require.NoError(t, err)
	require.NoError(t, postgres.Migrate(t.Context(), pool))
	return postgres.NewStore(pool)
}

func createUserWithSession(t *testing.T, store *postgres.Store) (account.User, string) {
	t.Helper()
	user, err := store.CreateUser(t.Context(), account.NewUser{Email: "alice@example.com", PasswordHash: "hash", CreatedAt: now})
	require.NoError(t, err)
	sessionID, err := store.StartSession(t.Context(), user.ID, now)
	require.NoError(t, err)
	return user, sessionID
}

func saveRefreshToken(t *testing.T, store *postgres.Store, sessionID, token string) []byte {
	t.Helper()
	sum := sha256.Sum256([]byte(token))
	err := store.SaveRefreshToken(t.Context(), account.NewRefreshToken{
		Hash: sum[:], SessionID: sessionID, CreatedAt: now, ExpiresAt: now.Add(time.Hour),
	})
	require.NoError(t, err)
	return sum[:]
}

func TestMigrateCanRunTwice(t *testing.T) {
	databaseURL := os.Getenv(databaseURLVariable)
	if databaseURL == "" {
		t.Skipf("%s is not set", databaseURLVariable)
	}
	pool, err := pgxpool.New(t.Context(), databaseURL)
	require.NoError(t, err)
	t.Cleanup(pool.Close)

	firstErr := postgres.Migrate(t.Context(), pool)
	secondErr := postgres.Migrate(t.Context(), pool)

	require.NoError(t, firstErr)
	require.NoError(t, secondErr)
}

func TestCreateUserRejectsADuplicateEmail(t *testing.T) {
	store := newStore(t)
	createUserWithSession(t, store)

	_, err := store.CreateUser(t.Context(), account.NewUser{Email: "alice@example.com", PasswordHash: "other", CreatedAt: now})

	require.ErrorIs(t, err, account.ErrEmailTaken)
}

func TestFindUserByEmailReturnsTheStoredHash(t *testing.T) {
	store := newStore(t)
	user, _ := createUserWithSession(t, store)

	found, err := store.FindUserByEmail(t.Context(), "alice@example.com")

	require.NoError(t, err)
	assert.Equal(t, user.ID, found.ID)
	assert.Equal(t, "hash", found.PasswordHash)
	assert.True(t, now.Equal(found.CreatedAt))
}

func TestFindUserReportsUnknownUsers(t *testing.T) {
	store := newStore(t)

	_, byEmailErr := store.FindUserByEmail(t.Context(), "nobody@example.com")
	_, byIDErr := store.FindUserByID(t.Context(), "00000000-0000-0000-0000-000000000000")

	require.ErrorIs(t, byEmailErr, account.ErrUserNotFound)
	require.ErrorIs(t, byIDErr, account.ErrUserNotFound)
}

func TestRefreshTokenCanBeUsedOnlyOnce(t *testing.T) {
	store := newStore(t)
	user, sessionID := createUserWithSession(t, store)
	hash := saveRefreshToken(t, store, sessionID, "token")

	first, firstErr := store.UseRefreshToken(t.Context(), hash, now)
	second, secondErr := store.UseRefreshToken(t.Context(), hash, now)

	require.NoError(t, firstErr)
	assert.Equal(t, account.UsedRefreshToken{
		SessionID: sessionID, UserID: user.ID, ExpiresAt: first.ExpiresAt, SessionRevoked: false,
	}, first)
	assert.True(t, now.Add(time.Hour).Equal(first.ExpiresAt))
	require.ErrorIs(t, secondErr, account.ErrRefreshTokenReused)
	assert.Equal(t, sessionID, second.SessionID)
}

func TestUnknownRefreshTokenIsNotFound(t *testing.T) {
	store := newStore(t)
	sum := sha256.Sum256([]byte("never-issued"))

	_, err := store.UseRefreshToken(t.Context(), sum[:], now)

	require.ErrorIs(t, err, account.ErrRefreshTokenNotFound)
}

func TestUsingARefreshTokenReportsARevokedSession(t *testing.T) {
	store := newStore(t)
	_, sessionID := createUserWithSession(t, store)
	hash := saveRefreshToken(t, store, sessionID, "token")
	require.NoError(t, store.RevokeSession(t.Context(), sessionID, now))

	used, err := store.UseRefreshToken(t.Context(), hash, now)

	require.NoError(t, err)
	assert.True(t, used.SessionRevoked)
}

func TestFullAccountFlowAgainstPostgres(t *testing.T) {
	store := newStore(t)
	random := rand.NewChaCha8([32]byte{1})
	clock := func() time.Time { return now }
	service, err := account.NewService(account.Dependencies{
		Store:                store,
		PasswordHasher:       password.NewHasher(password.Parameters{Memory: 64, Iterations: 1, Parallelism: 1, SaltLength: 16, KeyLength: 32}, random),
		AccessTokens:         accesstoken.NewIssuer([]byte("test-secret-of-at-least-thirty-two-bytes"), "test", time.Hour, clock),
		RefreshTokenLifetime: time.Hour,
		Now:                  clock,
		Random:               random,
	})
	require.NoError(t, err)

	signedUp, signUpErr := service.SignUp(t.Context(), "Bob@Example.com", "correct horse battery staple")
	signedIn, signInErr := service.SignInWithPassword(t.Context(), "bob@example.com", "correct horse battery staple")
	refreshed, refreshErr := service.Refresh(t.Context(), signedIn.RefreshToken)
	_, reuseErr := service.Refresh(t.Context(), signedIn.RefreshToken)
	_, afterReuseErr := service.Refresh(t.Context(), refreshed.RefreshToken)

	require.NoError(t, signUpErr)
	require.NoError(t, signInErr)
	require.NoError(t, refreshErr)
	assert.Equal(t, signedUp.User.ID, refreshed.User.ID)
	require.ErrorIs(t, reuseErr, account.ErrInvalidRefreshToken)
	require.ErrorIs(t, afterReuseErr, account.ErrInvalidRefreshToken)
}

func TestListUsersPagesNewestFirstWithTheTotal(t *testing.T) {
	store := newStore(t)
	for index, email := range []string{"first@example.com", "second@example.com", "third@example.com"} {
		_, err := store.CreateUser(t.Context(), account.NewUser{Email: email, PasswordHash: "hash", CreatedAt: now.Add(time.Duration(index) * time.Minute)})
		require.NoError(t, err)
	}

	page, err := store.ListUsers(t.Context(), account.UserQuery{Limit: 2, Offset: 0})

	require.NoError(t, err)
	require.Len(t, page.Users, 2)
	assert.Equal(t, "third@example.com", page.Users[0].Email)
	assert.Equal(t, "second@example.com", page.Users[1].Email)
	assert.Equal(t, 3, page.Total)
}

func TestListUsersFiltersWithoutWildcards(t *testing.T) {
	store := newStore(t)
	for _, email := range []string{"a_b@example.com", "axb@example.com"} {
		_, err := store.CreateUser(t.Context(), account.NewUser{Email: email, PasswordHash: "hash", CreatedAt: now})
		require.NoError(t, err)
	}

	page, err := store.ListUsers(t.Context(), account.UserQuery{EmailContains: "a_b", Limit: 10})

	require.NoError(t, err)
	require.Len(t, page.Users, 1)
	assert.Equal(t, "a_b@example.com", page.Users[0].Email)
	assert.Equal(t, 1, page.Total)
}

func TestListUsersPastTheLastPageStillCounts(t *testing.T) {
	store := newStore(t)
	createUserWithSession(t, store)

	page, err := store.ListUsers(t.Context(), account.UserQuery{Limit: 10, Offset: 10})

	require.NoError(t, err)
	assert.Empty(t, page.Users)
	assert.Equal(t, 1, page.Total)
}

func TestDeleteUserRemovesTheirRefreshTokens(t *testing.T) {
	store := newStore(t)
	user, sessionID := createUserWithSession(t, store)
	hash := saveRefreshToken(t, store, sessionID, "refresh")

	err := store.DeleteUser(t.Context(), user.ID)

	require.NoError(t, err)
	_, err = store.UseRefreshToken(t.Context(), hash, now)
	require.ErrorIs(t, err, account.ErrRefreshTokenNotFound)
}

func TestDeleteUserReportsUnknownAndMalformedIDs(t *testing.T) {
	tests := []struct {
		name string
		id   string
	}{
		{name: "unknown", id: "00000000-0000-0000-0000-000000000000"},
		{name: "not a UUID", id: "not-a-uuid"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			store := newStore(t)

			err := store.DeleteUser(t.Context(), test.id)

			require.ErrorIs(t, err, account.ErrUserNotFound)
		})
	}
}
