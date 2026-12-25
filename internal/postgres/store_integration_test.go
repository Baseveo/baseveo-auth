//go:build integration

package postgres_test

import (
	"crypto/sha256"
	"math/rand/v2"
	"os"
	"testing"
	"testing/fstest"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/baseveo/baseveo-auth/internal/accesstoken"
	"github.com/baseveo/baseveo-auth/internal/account"
	"github.com/baseveo/baseveo-auth/internal/password"
	"github.com/baseveo/baseveo-auth/internal/postgres"
	basetoken "github.com/baseveo/baseveo-go/accesstoken"
	"github.com/baseveo/baseveo-go/migrate"
)

// These tests need a disposable database: they drop and recreate the auth schema.
const databaseURLVariable = "BASEVEO_AUTH_TEST_DATABASE_URL"

var now = time.Date(2026, time.December, 4, 10, 0, 0, 0, time.UTC)

func newStore(t *testing.T) *postgres.Store {
	t.Helper()
	store, _ := newStoreAndPool(t)
	return store
}

// newStoreAndPool also returns the pool, for a test that writes rows as a restore would.
func newStoreAndPool(t *testing.T) (*postgres.Store, *pgxpool.Pool) {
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
	return postgres.NewStore(pool), pool
}

func createUserWithSession(t *testing.T, store *postgres.Store) (account.User, string) {
	t.Helper()
	user, err := store.CreateUser(t.Context(), account.NewUser{Email: "alice@example.com", PasswordHash: "hash", CreatedAt: now})
	require.NoError(t, err)
	session, err := store.StartSession(t.Context(), account.NewSession{UserID: user.ID, CreatedAt: now, Method: account.MethodPassword})
	require.NoError(t, err)
	return user, session.ID
}

// startSession opens another session of the user and returns its ID.
func startSession(t *testing.T, store *postgres.Store, userID string) string {
	t.Helper()
	session, err := store.StartSession(t.Context(), account.NewSession{UserID: userID, CreatedAt: now, Method: account.MethodPassword})
	require.NoError(t, err)
	return session.ID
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

// useRefreshToken exchanges the token of hash and returns what the store said of it.
func useRefreshToken(t *testing.T, store *postgres.Store, hash []byte) (account.UsedRefreshToken, error) {
	t.Helper()
	successor := sha256.Sum256(append([]byte("after "), hash...))
	var used account.UsedRefreshToken
	err := store.UseRefreshToken(t.Context(), hash, account.NewRefreshToken{Hash: successor[:], CreatedAt: now, ExpiresAt: now.Add(time.Hour)},
		func(found account.UsedRefreshToken) error {
			used = found
			return nil
		})
	return used, err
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

	first, firstErr := useRefreshToken(t, store, hash)
	_, secondErr := useRefreshToken(t, store, hash)

	require.NoError(t, firstErr)
	assert.Equal(t, account.UsedRefreshToken{
		Session: account.Session{
			ID: sessionID, AAL: account.AAL1,
			Methods: []account.AuthenticationMethod{{Method: account.MethodPassword, Timestamp: now}},
		},
		User: first.User, ExpiresAt: first.ExpiresAt, SessionRevoked: false,
	}, first)
	assert.Equal(t, user.ID, first.User.ID)
	assert.True(t, now.Add(time.Hour).Equal(first.ExpiresAt))
	require.ErrorIs(t, secondErr, account.ErrRefreshTokenReused)
}

func TestUnknownRefreshTokenIsNotFound(t *testing.T) {
	store := newStore(t)
	sum := sha256.Sum256([]byte("never-issued"))

	_, err := useRefreshToken(t, store, sum[:])

	require.ErrorIs(t, err, account.ErrRefreshTokenNotFound)
}

func TestUsingARefreshTokenReportsARevokedSession(t *testing.T) {
	store := newStore(t)
	_, sessionID := createUserWithSession(t, store)
	hash := saveRefreshToken(t, store, sessionID, "token")
	require.NoError(t, store.RevokeSession(t.Context(), sessionID, now))

	used, err := useRefreshToken(t, store, hash)

	require.NoError(t, err)
	assert.True(t, used.SessionRevoked)
}

func TestFullAccountFlowAgainstPostgres(t *testing.T) {
	store := newStore(t)
	random := rand.NewChaCha8([32]byte{1})
	clock := func() time.Time { return now }
	signingKey, err := basetoken.GenerateKey(rand.NewChaCha8([32]byte{9}))
	require.NoError(t, err)
	accessTokens, err := accesstoken.NewIssuer(signingKey, nil, "test", time.Hour, clock)
	require.NoError(t, err)
	service, err := account.NewService(account.Dependencies{
		Store:                store,
		PasswordHasher:       password.NewHasher(password.Parameters{Memory: 64, Iterations: 1, Parallelism: 1, SaltLength: 16, KeyLength: 32}, random, 4),
		AccessTokens:         accessTokens,
		RefreshTokenLifetime: time.Hour,
		Now:                  clock,
		Random:               random,
	})
	require.NoError(t, err)

	signedUp, signUpErr := service.SignUp(t.Context(), "Bob@Example.com", "correct horse battery staple", nil, "")
	signedIn, signInErr := service.SignInWithPassword(t.Context(), "bob@example.com", "correct horse battery staple")
	refreshed, refreshErr := service.Refresh(t.Context(), signedIn.RefreshToken)
	_, reuseErr := service.Refresh(t.Context(), signedIn.RefreshToken)
	_, afterReuseErr := service.Refresh(t.Context(), refreshed.RefreshToken)

	require.NoError(t, signUpErr)
	require.NoError(t, signInErr)
	require.NoError(t, refreshErr)
	require.NotNil(t, signedUp.Session)
	assert.Equal(t, signedUp.Session.User.ID, refreshed.User.ID)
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
	_, err = useRefreshToken(t, store, hash)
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

func saveOneTimeToken(t *testing.T, store *postgres.Store, userID string, purpose account.Purpose, token string, createdAt time.Time) []byte {
	t.Helper()
	sum := sha256.Sum256([]byte(token))
	err := store.SaveOneTimeToken(t.Context(), account.NewOneTimeToken{
		Hash: sum[:], UserID: userID, Purpose: purpose, CreatedAt: createdAt, ExpiresAt: createdAt.Add(time.Hour),
	}, createdAt.Add(-time.Minute))
	require.NoError(t, err)
	return sum[:]
}

func TestNewUsersStartUnconfirmedUnlessToldOtherwise(t *testing.T) {
	store := newStore(t)
	unconfirmed, err := store.CreateUser(t.Context(), account.NewUser{Email: "alice@example.com", PasswordHash: "hash", CreatedAt: now})
	require.NoError(t, err)
	confirmed, err := store.CreateUser(t.Context(), account.NewUser{Email: "bob@example.com", PasswordHash: "hash", CreatedAt: now, EmailConfirmedAt: now})
	require.NoError(t, err)

	foundUnconfirmed, unconfirmedErr := store.FindUserByID(t.Context(), unconfirmed.ID)
	foundConfirmed, confirmedErr := store.FindUserByEmail(t.Context(), "bob@example.com")

	require.NoError(t, unconfirmedErr)
	require.NoError(t, confirmedErr)
	assert.True(t, foundUnconfirmed.EmailConfirmedAt.IsZero())
	assert.True(t, now.Equal(foundConfirmed.EmailConfirmedAt))
	assert.Equal(t, confirmed.ID, foundConfirmed.ID)
}

func TestConfirmEmailKeepsTheFirstConfirmationTime(t *testing.T) {
	store := newStore(t)
	user, _ := createUserWithSession(t, store)
	require.NoError(t, store.ConfirmEmail(t.Context(), user.ID, now))

	require.NoError(t, store.ConfirmEmail(t.Context(), user.ID, now.Add(time.Hour)))

	found, err := store.FindUserByID(t.Context(), user.ID)
	require.NoError(t, err)
	assert.True(t, now.Equal(found.EmailConfirmedAt))
}

func TestOneTimeTokenCanBeUsedOnlyOnce(t *testing.T) {
	store := newStore(t)
	user, _ := createUserWithSession(t, store)
	hash := saveOneTimeToken(t, store, user.ID, account.PurposeEmailConfirmation, "link", now)

	used, firstErr := store.UseOneTimeToken(t.Context(), hash, account.PurposeEmailConfirmation, now)
	_, secondErr := store.UseOneTimeToken(t.Context(), hash, account.PurposeEmailConfirmation, now)

	require.NoError(t, firstErr)
	assert.Equal(t, user.ID, used.UserID)
	require.ErrorIs(t, secondErr, account.ErrLinkUsed)
}

func TestOneTimeTokenRefusesTheWrongPurposeAndExpiry(t *testing.T) {
	tests := []struct {
		name     string
		purpose  account.Purpose
		usedAt   time.Time
		expected error
	}{
		{name: "other purpose", purpose: account.PurposePasswordRecovery, usedAt: now, expected: account.ErrUnknownLink},
		{name: "expired", purpose: account.PurposeEmailConfirmation, usedAt: now.Add(time.Hour), expected: account.ErrLinkExpired},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			store := newStore(t)
			user, _ := createUserWithSession(t, store)
			hash := saveOneTimeToken(t, store, user.ID, account.PurposeEmailConfirmation, "link", now)

			_, err := store.UseOneTimeToken(t.Context(), hash, test.purpose, test.usedAt)

			require.ErrorIs(t, err, test.expected)
		})
	}
}

func TestSaveOneTimeTokenThrottlesAndReplacesEarlierTokens(t *testing.T) {
	store := newStore(t)
	user, _ := createUserWithSession(t, store)
	earlier := saveOneTimeToken(t, store, user.ID, account.PurposeEmailConfirmation, "earlier", now)
	sum := sha256.Sum256([]byte("too soon"))

	throttledErr := store.SaveOneTimeToken(t.Context(), account.NewOneTimeToken{
		Hash: sum[:], UserID: user.ID, Purpose: account.PurposeEmailConfirmation, CreatedAt: now.Add(30 * time.Second), ExpiresAt: now.Add(time.Hour),
	}, now.Add(30*time.Second-time.Minute))
	later := saveOneTimeToken(t, store, user.ID, account.PurposeEmailConfirmation, "later", now.Add(2*time.Minute))

	require.ErrorIs(t, throttledErr, account.ErrTooManyEmails)
	_, earlierErr := store.UseOneTimeToken(t.Context(), earlier, account.PurposeEmailConfirmation, now.Add(2*time.Minute))
	require.ErrorIs(t, earlierErr, account.ErrUnknownLink)
	_, laterErr := store.UseOneTimeToken(t.Context(), later, account.PurposeEmailConfirmation, now.Add(2*time.Minute))
	require.NoError(t, laterErr)
}

func TestUpdatePasswordAndRevokeOtherSessions(t *testing.T) {
	store := newStore(t)
	user, keptSessionID := createUserWithSession(t, store)
	otherSessionID := startSession(t, store, user.ID)
	keptHash := saveRefreshToken(t, store, keptSessionID, "kept")
	otherHash := saveRefreshToken(t, store, otherSessionID, "other")

	require.NoError(t, store.UpdatePassword(t.Context(), user.ID, "new hash", now))
	require.NoError(t, store.RevokeOtherSessions(t.Context(), user.ID, keptSessionID, now))

	found, err := store.FindUserByEmail(t.Context(), "alice@example.com")
	require.NoError(t, err)
	assert.Equal(t, "new hash", found.PasswordHash)
	kept, err := useRefreshToken(t, store, keptHash)
	require.NoError(t, err)
	assert.False(t, kept.SessionRevoked)
	other, err := useRefreshToken(t, store, otherHash)
	require.NoError(t, err)
	assert.True(t, other.SessionRevoked)
}

func TestMigrationConfirmsAccountsCreatedBeforeIt(t *testing.T) {
	databaseURL := os.Getenv(databaseURLVariable)
	if databaseURL == "" {
		t.Skipf("%s is not set", databaseURLVariable)
	}
	pool, err := pgxpool.New(t.Context(), databaseURL)
	require.NoError(t, err)
	t.Cleanup(pool.Close)
	_, err = pool.Exec(t.Context(), "DROP SCHEMA IF EXISTS auth CASCADE")
	require.NoError(t, err)
	store := newStoreAtFirstMigration(t, pool)

	require.NoError(t, postgres.Migrate(t.Context(), pool))

	found, err := store.FindUserByEmail(t.Context(), "alice@example.com")
	require.NoError(t, err)
	assert.True(t, now.Equal(found.EmailConfirmedAt))
}

// newStoreAtFirstMigration applies only the first migration, as a database deployed before
// email confirmation would be, and adds a user to it.
func newStoreAtFirstMigration(t *testing.T, pool *pgxpool.Pool) *postgres.Store {
	t.Helper()
	firstMigration, err := os.ReadFile("migrations/0001_accounts.sql")
	require.NoError(t, err)
	err = migrate.Run(t.Context(), pool, migrate.Plan{
		Schema: "auth",
		Files:  fstest.MapFS{"0001_accounts.sql": {Data: firstMigration}},
	})
	require.NoError(t, err)
	_, err = pool.Exec(t.Context(), `
		INSERT INTO auth.users (email, password_hash, created_at, updated_at)
		VALUES ('alice@example.com', 'hash', $1, $1)`, now)
	require.NoError(t, err)
	return postgres.NewStore(pool)
}

func saveTokenWithCode(t *testing.T, store *postgres.Store, userID, code string) {
	t.Helper()
	tokenSum := sha256.Sum256([]byte("link of " + code))
	codeSum := sha256.Sum256([]byte(code))
	err := store.SaveOneTimeToken(t.Context(), account.NewOneTimeToken{
		Hash: tokenSum[:], CodeHash: codeSum[:], UserID: userID, Purpose: account.PurposeMagicLink, CreatedAt: now, ExpiresAt: now.Add(time.Hour),
	}, now.Add(-time.Minute))
	require.NoError(t, err)
}

func codeHash(code string) []byte {
	sum := sha256.Sum256([]byte(code))
	return sum[:]
}

func TestUsersCanHaveNoPassword(t *testing.T) {
	store := newStore(t)
	user, err := store.CreateUser(t.Context(), account.NewUser{Email: "bob@example.com", CreatedAt: now})
	require.NoError(t, err)

	found, findErr := store.FindUserByEmail(t.Context(), "bob@example.com")

	require.NoError(t, findErr)
	assert.Equal(t, user.ID, found.ID)
	assert.Empty(t, found.PasswordHash)
}

func TestUpdatePasswordWithAnEmptyHashRemovesThePassword(t *testing.T) {
	store := newStore(t)
	createUserWithSession(t, store)
	found, err := store.FindUserByEmail(t.Context(), "alice@example.com")
	require.NoError(t, err)

	require.NoError(t, store.UpdatePassword(t.Context(), found.ID, "", now))

	updated, err := store.FindUserByEmail(t.Context(), "alice@example.com")
	require.NoError(t, err)
	assert.Empty(t, updated.PasswordHash)
}

func TestOneTimeCodeWorksOnceWithTheRightCode(t *testing.T) {
	store := newStore(t)
	user, _ := createUserWithSession(t, store)
	saveTokenWithCode(t, store, user.ID, "123456")

	_, firstErr := store.UseOneTimeCode(t.Context(), user.ID, account.PurposeMagicLink, codeHash("123456"), now, codeLimits)
	_, secondErr := store.UseOneTimeCode(t.Context(), user.ID, account.PurposeMagicLink, codeHash("123456"), now, codeLimits)

	require.NoError(t, firstErr)
	require.ErrorIs(t, secondErr, account.ErrInvalidLink)
}

func TestOneTimeCodeStopsWorkingAfterTheMaximumOfWrongAttempts(t *testing.T) {
	store := newStore(t)
	user, _ := createUserWithSession(t, store)
	saveTokenWithCode(t, store, user.ID, "123456")
	for range 5 {
		_, err := store.UseOneTimeCode(t.Context(), user.ID, account.PurposeMagicLink, codeHash("000000"), now, codeLimits)
		require.ErrorIs(t, err, account.ErrInvalidLink)
	}

	_, err := store.UseOneTimeCode(t.Context(), user.ID, account.PurposeMagicLink, codeHash("123456"), now, codeLimits)

	require.ErrorIs(t, err, account.ErrInvalidLink)
}

func TestRevokeAllSessionsEndsEverySessionOfTheUser(t *testing.T) {
	store := newStore(t)
	user, firstSessionID := createUserWithSession(t, store)
	secondSessionID := startSession(t, store, user.ID)
	firstHash := saveRefreshToken(t, store, firstSessionID, "first")
	secondHash := saveRefreshToken(t, store, secondSessionID, "second")

	require.NoError(t, store.RevokeAllSessions(t.Context(), user.ID, now))

	first, err := useRefreshToken(t, store, firstHash)
	require.NoError(t, err)
	second, err := useRefreshToken(t, store, secondHash)
	require.NoError(t, err)
	assert.True(t, first.SessionRevoked)
	assert.True(t, second.SessionRevoked)
}

func TestAnOAuthFlowCanBeTakenOnceBeforeItExpires(t *testing.T) {
	store := newStore(t)
	flow := account.OAuthFlow{
		StateHash: codeHash("state"), Provider: "github", RedirectTo: "https://app.example.com/",
		CodeChallenge: "challenge", ProviderCodeVerifier: "verifier", Nonce: "nonce", CreatedAt: now, ExpiresAt: now.Add(10 * time.Minute),
	}
	require.NoError(t, store.SaveOAuthFlow(t.Context(), flow))

	taken, firstErr := store.TakeOAuthFlow(t.Context(), codeHash("state"), now)
	_, secondErr := store.TakeOAuthFlow(t.Context(), codeHash("state"), now)

	require.NoError(t, firstErr)
	assert.Equal(t, "github", taken.Provider)
	assert.Equal(t, "https://app.example.com/", taken.RedirectTo)
	assert.Equal(t, "challenge", taken.CodeChallenge)
	assert.Equal(t, "verifier", taken.ProviderCodeVerifier)
	assert.Equal(t, "nonce", taken.Nonce)
	require.ErrorIs(t, secondErr, account.ErrInvalidOAuthState)
}

func TestAnExpiredOAuthFlowCannotBeTaken(t *testing.T) {
	store := newStore(t)
	require.NoError(t, store.SaveOAuthFlow(t.Context(), account.OAuthFlow{
		StateHash: codeHash("state"), Provider: "github", RedirectTo: "https://app.example.com/",
		CodeChallenge: "challenge", ProviderCodeVerifier: "verifier", CreatedAt: now, ExpiresAt: now.Add(10 * time.Minute),
	}))

	_, err := store.TakeOAuthFlow(t.Context(), codeHash("state"), now.Add(10*time.Minute))

	require.ErrorIs(t, err, account.ErrInvalidOAuthState)
}

func TestAProviderAccountStaysLinkedToItsFirstUser(t *testing.T) {
	store := newStore(t)
	first, _ := createUserWithSession(t, store)
	second, err := store.CreateUser(t.Context(), account.NewUser{Email: "bob@example.com", CreatedAt: now})
	require.NoError(t, err)
	_, notLinkedErr := store.SignInIdentity(t.Context(), "github", "42", now)
	require.NoError(t, store.LinkIdentity(t.Context(), account.NewIdentity{UserID: first.ID, Provider: "github", ProviderUserID: "42", Email: "alice@example.com", SignedInAt: now}))

	require.NoError(t, store.LinkIdentity(t.Context(), account.NewIdentity{UserID: second.ID, Provider: "github", ProviderUserID: "42", Email: "bob@example.com", SignedInAt: now}))

	require.ErrorIs(t, notLinkedErr, account.ErrUserNotFound)
	userID, err := store.SignInIdentity(t.Context(), "github", "42", now.Add(time.Hour))
	require.NoError(t, err)
	assert.Equal(t, first.ID, userID)
}

func saveAuthCode(t *testing.T, store *postgres.Store, userID string) {
	t.Helper()
	require.NoError(t, store.SaveAuthCode(t.Context(), account.NewAuthCode{
		Hash: codeHash("auth code"), UserID: userID, CodeChallenge: "challenge", CreatedAt: now, ExpiresAt: now.Add(5 * time.Minute),
	}))
}

func TestAnAuthorizationCodeWorksOnce(t *testing.T) {
	store := newStore(t)
	user, _ := createUserWithSession(t, store)
	saveAuthCode(t, store, user.ID)

	used, firstErr := store.UseAuthCode(t.Context(), codeHash("auth code"), now)
	_, secondErr := store.UseAuthCode(t.Context(), codeHash("auth code"), now)

	require.NoError(t, firstErr)
	assert.Equal(t, account.UsedAuthCode{UserID: user.ID, CodeChallenge: "challenge"}, used)
	require.ErrorIs(t, secondErr, account.ErrInvalidAuthCode)
}

func TestAnExpiredAuthorizationCodeCannotBeUsed(t *testing.T) {
	store := newStore(t)
	user, _ := createUserWithSession(t, store)
	saveAuthCode(t, store, user.ID)

	_, err := store.UseAuthCode(t.Context(), codeHash("auth code"), now.Add(5*time.Minute))

	require.ErrorIs(t, err, account.ErrInvalidAuthCode)
}

func TestDeletingAUserRemovesTheirIdentities(t *testing.T) {
	store := newStore(t)
	user, _ := createUserWithSession(t, store)
	require.NoError(t, store.LinkIdentity(t.Context(), account.NewIdentity{UserID: user.ID, Provider: "github", ProviderUserID: "42", Email: "alice@example.com", SignedInAt: now}))

	require.NoError(t, store.DeleteUser(t.Context(), user.ID))

	_, err := store.SignInIdentity(t.Context(), "github", "42", now)
	require.ErrorIs(t, err, account.ErrUserNotFound)
}

func TestReplacePasswordHashReplacesTheHashItWasGiven(t *testing.T) {
	store := newStore(t)
	user, _ := createUserWithSession(t, store)

	require.NoError(t, store.ReplacePasswordHash(t.Context(), user.ID, "hash", "stronger hash"))

	found, err := store.FindUserByEmail(t.Context(), "alice@example.com")
	require.NoError(t, err)
	assert.Equal(t, "stronger hash", found.PasswordHash)
}

func TestReplacePasswordHashKeepsAPasswordChangedMeanwhile(t *testing.T) {
	store := newStore(t)
	user, _ := createUserWithSession(t, store)
	require.NoError(t, store.UpdatePassword(t.Context(), user.ID, "new password hash", now))

	require.NoError(t, store.ReplacePasswordHash(t.Context(), user.ID, "hash", "stronger hash"))

	found, err := store.FindUserByEmail(t.Context(), "alice@example.com")
	require.NoError(t, err)
	assert.Equal(t, "new password hash", found.PasswordHash)
}

func TestAReauthenticationCodeIsStoredAndUsedOnce(t *testing.T) {
	store := newStore(t)
	user, _ := createUserWithSession(t, store)
	tokenSum := sha256.Sum256([]byte("unused link of a reauthentication code"))
	err := store.SaveOneTimeToken(t.Context(), account.NewOneTimeToken{
		Hash: tokenSum[:], CodeHash: codeHash("314159"), UserID: user.ID, Purpose: account.PurposeReauthentication,
		Email: user.Email, CreatedAt: now, ExpiresAt: now.Add(10 * time.Minute),
	}, now.Add(-time.Minute))
	require.NoError(t, err)
	_, err = store.UseOneTimeCode(t.Context(), user.ID, account.PurposeReauthentication, codeHash("314159"), now.Add(time.Minute), codeLimits)
	require.NoError(t, err)

	_, err = store.UseOneTimeCode(t.Context(), user.ID, account.PurposeReauthentication, codeHash("314159"), now.Add(time.Minute), codeLimits)

	assert.ErrorIs(t, err, account.ErrInvalidLink)
}

func TestUseReauthenticationAcceptsOnlyAFreshProofOfThisOpenSession(t *testing.T) {
	tests := []struct {
		name string
		// prove makes, or not, a proof for the session that UseReauthentication then gets, and
		// returns that session's ID.
		prove     func(t *testing.T, store *postgres.Store, userID, sessionID string) string
		notBefore time.Time
		wantErr   error
	}{
		{name: "second factor verified in the session", notBefore: now.Add(-5 * time.Minute), prove: elevate},
		{name: "session opened with a proof", notBefore: now.Add(-5 * time.Minute), prove: func(t *testing.T, store *postgres.Store, userID, _ string) string {
			session, err := store.StartSession(t.Context(), account.NewSession{UserID: userID, CreatedAt: now, Method: account.MethodMagicLink, ReauthenticatedAt: now})
			require.NoError(t, err)
			return session.ID
		}},
		{name: "no proof", notBefore: now.Add(-5 * time.Minute), wantErr: account.ErrReauthenticationNeeded, prove: func(_ *testing.T, _ *postgres.Store, _, sessionID string) string {
			return sessionID
		}},
		{name: "proof older than the window", notBefore: now.Add(time.Second), wantErr: account.ErrReauthenticationNeeded, prove: elevate},
		{name: "proof of another session", notBefore: now.Add(-5 * time.Minute), wantErr: account.ErrReauthenticationNeeded, prove: func(t *testing.T, store *postgres.Store, userID, sessionID string) string {
			elevate(t, store, userID, sessionID)
			return startSession(t, store, userID)
		}},
		{name: "proof of a revoked session", notBefore: now.Add(-5 * time.Minute), wantErr: account.ErrReauthenticationNeeded, prove: func(t *testing.T, store *postgres.Store, userID, sessionID string) string {
			elevate(t, store, userID, sessionID)
			require.NoError(t, store.RevokeSession(t.Context(), sessionID, now))
			return sessionID
		}},
		{name: "session ID that is not one", notBefore: now.Add(-5 * time.Minute), wantErr: account.ErrReauthenticationNeeded, prove: func(_ *testing.T, _ *postgres.Store, _, _ string) string {
			return "not-a-session"
		}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			store := newStore(t)
			user, sessionID := createUserWithSession(t, store)
			usedSessionID := test.prove(t, store, user.ID, sessionID)

			err := store.UseReauthentication(t.Context(), user.ID, usedSessionID, test.notBefore)

			if test.wantErr == nil {
				assert.NoError(t, err)
				return
			}
			assert.ErrorIs(t, err, test.wantErr)
		})
	}
}

// elevate verifies a second factor in the session at now, which records a fresh proof.
func elevate(t *testing.T, store *postgres.Store, _, sessionID string) string {
	t.Helper()
	_, err := store.ElevateSession(t.Context(), sessionID, account.AuthenticationMethod{Method: account.MethodTOTP, Timestamp: now})
	require.NoError(t, err)
	return sessionID
}

func TestASessionProofIsUsedOnce(t *testing.T) {
	store := newStore(t)
	user, sessionID := createUserWithSession(t, store)
	elevate(t, store, user.ID, sessionID)
	require.NoError(t, store.UseReauthentication(t.Context(), user.ID, sessionID, now.Add(-5*time.Minute)))

	err := store.UseReauthentication(t.Context(), user.ID, sessionID, now.Add(-5*time.Minute))

	assert.ErrorIs(t, err, account.ErrReauthenticationNeeded)
}

func TestAnAddedTokenWorksNextToTheSavedOne(t *testing.T) {
	store := newStore(t)
	user, _ := createUserWithSession(t, store)
	toNew := saveOneTimeToken(t, store, user.ID, account.PurposeEmailChange, "to the new address", now)
	toCurrent := sha256.Sum256([]byte("to the current address"))
	require.NoError(t, store.AddOneTimeToken(t.Context(), account.NewOneTimeToken{
		Hash: toCurrent[:], UserID: user.ID, Purpose: account.PurposeEmailChange, Email: user.Email, CreatedAt: now, ExpiresAt: now.Add(time.Hour),
	}))

	_, newErr := store.UseOneTimeToken(t.Context(), toNew, account.PurposeEmailChange, now)
	used, currentErr := store.UseOneTimeToken(t.Context(), toCurrent[:], account.PurposeEmailChange, now)

	require.NoError(t, newErr)
	require.NoError(t, currentErr)
	assert.Equal(t, user.Email, used.Email)
}

func TestTheNextSavedTokenReplacesTheAddedOneToo(t *testing.T) {
	store := newStore(t)
	user, _ := createUserWithSession(t, store)
	saveOneTimeToken(t, store, user.ID, account.PurposeEmailChange, "earlier, to the new address", now)
	added := sha256.Sum256([]byte("earlier, to the current address"))
	require.NoError(t, store.AddOneTimeToken(t.Context(), account.NewOneTimeToken{
		Hash: added[:], UserID: user.ID, Purpose: account.PurposeEmailChange, Email: user.Email, CreatedAt: now, ExpiresAt: now.Add(time.Hour),
	}))
	saveOneTimeToken(t, store, user.ID, account.PurposeEmailChange, "later", now.Add(2*time.Minute))

	_, err := store.UseOneTimeToken(t.Context(), added[:], account.PurposeEmailChange, now.Add(2*time.Minute))

	assert.ErrorIs(t, err, account.ErrUnknownLink)
}

func TestUpdateUserRecordsWhichAddressConfirmedAnEmailChange(t *testing.T) {
	store := newStore(t)
	user, _ := createUserWithSession(t, store)

	_, err := store.UpdateUser(t.Context(), user.ID, func(stored *account.StoredUser) error {
		stored.NewEmail, stored.EmailChangeConfirmedBy = "alice@new.example.com", account.NewAddress
		return nil
	}, now)

	require.NoError(t, err)
	found, err := store.FindUserByEmail(t.Context(), user.Email)
	require.NoError(t, err)
	assert.Equal(t, account.NewAddress, found.EmailChangeConfirmedBy)
}
