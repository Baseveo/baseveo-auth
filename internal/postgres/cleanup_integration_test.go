//go:build integration

package postgres_test

import (
	"os"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/baseveo/baseveo-auth/internal/cleanup"
	"github.com/baseveo/baseveo-auth/internal/postgres"
)

var cleanupPolicy = cleanup.Cleaner{UnconfirmedUserRetention: 7 * 24 * time.Hour}.Policy(now)

// newStoreWithPool gives a store on a fresh auth schema and a pool to arrange and inspect rows.
func newStoreWithPool(t *testing.T) (*postgres.Store, *pgxpool.Pool) {
	t.Helper()
	store := newStore(t)
	pool, err := pgxpool.New(t.Context(), os.Getenv(databaseURLVariable))
	require.NoError(t, err)
	t.Cleanup(pool.Close)
	return store, pool
}

// exec runs a statement that arranges rows and returns the text of the first column it returns,
// if any.
func exec(t *testing.T, pool *pgxpool.Pool, query string, arguments ...any) string {
	t.Helper()
	var value string
	rows, err := pool.Query(t.Context(), query, arguments...)
	require.NoError(t, err)
	defer rows.Close()
	if rows.Next() {
		require.NoError(t, rows.Scan(&value))
	}
	require.NoError(t, rows.Err())
	return value
}

func exists(t *testing.T, pool *pgxpool.Pool, query string, arguments ...any) bool {
	t.Helper()
	var found bool
	require.NoError(t, pool.QueryRow(t.Context(), "SELECT EXISTS ("+query+")", arguments...).Scan(&found))
	return found
}

// insertUser adds a user created at createdAt and returns its ID. confirmed and signedIn set
// email_confirmed_at and last_sign_in_at to createdAt.
func insertUser(t *testing.T, pool *pgxpool.Pool, email string, createdAt time.Time, confirmed, signedIn bool) string {
	t.Helper()
	return exec(t, pool, `
		INSERT INTO auth.users (email, created_at, updated_at, email_confirmed_at, last_sign_in_at)
		VALUES ($1, $2, $2, CASE WHEN $3 THEN $2::timestamptz END, CASE WHEN $4 THEN $2::timestamptz END)
		RETURNING id::text`,
		email, createdAt, confirmed, signedIn)
}

func insertSession(t *testing.T, pool *pgxpool.Pool, userID string, createdAt time.Time, revokedAt *time.Time) string {
	t.Helper()
	return exec(t, pool, `
		INSERT INTO auth.sessions (user_id, created_at, revoked_at) VALUES ($1::uuid, $2, $3) RETURNING id::text`,
		userID, createdAt, revokedAt)
}

func insertRefreshToken(t *testing.T, pool *pgxpool.Pool, hash, sessionID string, expiresAt time.Time) {
	t.Helper()
	exec(t, pool, `
		INSERT INTO auth.refresh_tokens (token_hash, session_id, created_at, expires_at)
		VALUES ($1::bytea, $2::uuid, $3, $4)`,
		[]byte(hash), sessionID, expiresAt.Add(-30*24*time.Hour), expiresAt)
}

func insertOneTimeToken(t *testing.T, pool *pgxpool.Pool, hash, userID string, expiresAt time.Time, usedAt *time.Time) {
	t.Helper()
	exec(t, pool, `
		INSERT INTO auth.one_time_tokens (token_hash, user_id, purpose, created_at, expires_at, used_at)
		VALUES ($1::bytea, $2::uuid, 'email_confirmation', $3, $4, $5)`,
		[]byte(hash), userID, expiresAt.Add(-24*time.Hour), expiresAt, usedAt)
}

func at(moment time.Time) *time.Time { return &moment }

func TestCleanDeletesEndedTokensAfterTheGracePeriod(t *testing.T) {
	store, pool := newStoreWithPool(t)
	userID := insertUser(t, pool, "alice@example.com", now.Add(-60*24*time.Hour), true, true)
	sessionID := insertSession(t, pool, userID, now.Add(-60*24*time.Hour), nil)
	insertRefreshToken(t, pool, "long expired", sessionID, now.Add(-2*24*time.Hour))
	insertRefreshToken(t, pool, "recently expired", sessionID, now.Add(-time.Hour))
	insertRefreshToken(t, pool, "live", sessionID, now.Add(24*time.Hour))
	insertOneTimeToken(t, pool, "long expired", userID, now.Add(-2*24*time.Hour), nil)
	insertOneTimeToken(t, pool, "long used", userID, now.Add(time.Hour), at(now.Add(-2*24*time.Hour)))
	insertOneTimeToken(t, pool, "recently used", userID, now.Add(time.Hour), at(now.Add(-time.Hour)))
	exec(t, pool, `
		INSERT INTO auth.oauth_flows (state_hash, provider, redirect_to, code_challenge, provider_code_verifier, nonce, created_at, expires_at)
		VALUES ('long expired', 'github', 'https://example.com', 'c', 'v', 'n', $1, $1),
		       ('live', 'github', 'https://example.com', 'c', 'v', 'n', $2, $2)`,
		now.Add(-2*24*time.Hour), now.Add(time.Minute))
	exec(t, pool, `
		INSERT INTO auth.oauth_codes (code_hash, user_id, code_challenge, created_at, expires_at, used_at)
		VALUES ('long used', $1::uuid, 'c', $2, $3, $2), ('live', $1::uuid, 'c', $3, $3, NULL)`,
		userID, now.Add(-2*24*time.Hour), now.Add(time.Minute))
	factorID := exec(t, pool, `
		INSERT INTO auth.mfa_factors (id, user_id, factor_type, status, sealed_secret, created_at, updated_at)
		VALUES (gen_random_uuid(), $1::uuid, 'totp', 'verified', 'sealed', $2, $2) RETURNING id::text`,
		userID, now.Add(-60*24*time.Hour))
	exec(t, pool, `
		INSERT INTO auth.mfa_challenges (factor_id, session_id, created_at, expires_at)
		VALUES ($1::uuid, $2::uuid, $3, $3), ($1::uuid, $2::uuid, $4, $4)`,
		factorID, sessionID, now.Add(-2*24*time.Hour), now.Add(time.Minute))

	result, err := store.Clean(t.Context(), cleanupPolicy)

	require.NoError(t, err)
	assert.Equal(t, cleanup.Result{RefreshTokens: 1, OneTimeTokens: 2, OAuthFlows: 1, OAuthCodes: 1, Challenges: 1}, result)
	assert.False(t, exists(t, pool, `SELECT FROM auth.refresh_tokens WHERE token_hash = 'long expired'`))
	assert.True(t, exists(t, pool, `SELECT FROM auth.refresh_tokens WHERE token_hash = 'recently expired'`))
	assert.True(t, exists(t, pool, `SELECT FROM auth.one_time_tokens WHERE token_hash = 'recently used'`))
	assert.True(t, exists(t, pool, `SELECT FROM auth.oauth_flows WHERE state_hash = 'live'`))
	assert.True(t, exists(t, pool, `SELECT FROM auth.oauth_codes WHERE code_hash = 'live'`))
	assert.True(t, exists(t, pool, `SELECT FROM auth.mfa_challenges WHERE expires_at > $1`, now))
}

func TestCleanDeletesPasswordFailuresAfterTheGracePeriod(t *testing.T) {
	store, pool := newStoreWithPool(t)
	exec(t, pool, `
		INSERT INTO auth.password_failures (email, failed_at)
		VALUES ('nobody@example.com', $1), ('alice@example.com', $2)`,
		now.Add(-2*24*time.Hour), now.Add(-time.Minute))

	result, err := store.Clean(t.Context(), cleanupPolicy)

	require.NoError(t, err)
	assert.Equal(t, cleanup.Result{PasswordFailures: 1}, result)
	assert.True(t, exists(t, pool, `SELECT FROM auth.password_failures WHERE email = 'alice@example.com'`))
}

func TestCleanDeletesEndedSessions(t *testing.T) {
	store, pool := newStoreWithPool(t)
	longAgo := now.Add(-60 * 24 * time.Hour)
	userID := insertUser(t, pool, "alice@example.com", longAgo, true, true)
	revokedLongAgo := insertSession(t, pool, userID, longAgo, at(now.Add(-2*24*time.Hour)))
	insertRefreshToken(t, pool, "of a revoked session", revokedLongAgo, now.Add(24*time.Hour))
	revokedRecently := insertSession(t, pool, userID, longAgo, at(now.Add(-time.Hour)))
	expired := insertSession(t, pool, userID, longAgo, nil)
	insertRefreshToken(t, pool, "expired", expired, now.Add(-2*24*time.Hour))
	live := insertSession(t, pool, userID, longAgo, nil)
	insertRefreshToken(t, pool, "live", live, now.Add(24*time.Hour))
	justStarted := insertSession(t, pool, userID, now, nil)

	result, err := store.Clean(t.Context(), cleanupPolicy)

	require.NoError(t, err)
	assert.Equal(t, int64(2), result.Sessions)
	for _, id := range []string{revokedLongAgo, expired} {
		assert.False(t, exists(t, pool, `SELECT FROM auth.sessions WHERE id = $1::uuid`, id), id)
	}
	for _, id := range []string{revokedRecently, live, justStarted} {
		assert.True(t, exists(t, pool, `SELECT FROM auth.sessions WHERE id = $1::uuid`, id), id)
	}
	assert.False(t, exists(t, pool, `SELECT FROM auth.refresh_tokens WHERE token_hash = 'of a revoked session'`))
}

func TestCleanKeepsTheSessionsOfApplicationsUntilTheyExpire(t *testing.T) {
	store, pool := newStoreWithPool(t)
	userID := insertUser(t, pool, "alice@example.com", now.Add(-60*24*time.Hour), true, true)
	start := func(createdAt, expiresAt time.Time) string {
		var id string
		require.NoError(t, pool.QueryRow(t.Context(), `
			WITH session AS (
				INSERT INTO auth.sessions (user_id, created_at, application, last_used_at, expires_at)
				VALUES ($1::uuid, $2, 'web', $2, $3) RETURNING id
			)
			INSERT INTO auth.session_credentials (credential_hash, session_id, aal, authentication_methods, created_at, first_used_at)
			SELECT uuid_send(id), id, 'aal1', '[]', $2, $2 FROM session RETURNING session_id::text`,
			userID, createdAt, expiresAt).Scan(&id))
		return id
	}
	longExpired := start(now.Add(-40*24*time.Hour), now.Add(-10*24*time.Hour))
	justExpired := start(now.Add(-30*24*time.Hour), now.Add(-time.Hour))
	live := start(now.Add(-29*24*time.Hour), now.Add(24*time.Hour))

	result, err := store.Clean(t.Context(), cleanupPolicy)

	require.NoError(t, err)
	assert.Equal(t, int64(1), result.Sessions)
	assert.False(t, exists(t, pool, `SELECT FROM auth.session_credentials WHERE session_id = $1::uuid`, longExpired))
	for _, id := range []string{justExpired, live} {
		assert.True(t, exists(t, pool, `SELECT FROM auth.session_credentials WHERE session_id = $1::uuid`, id), id)
	}
}

func TestCleanDeletesOldAccountsThatWereNeverConfirmed(t *testing.T) {
	store, pool := newStoreWithPool(t)
	old := now.Add(-8 * 24 * time.Hour)
	unconfirmed := insertUser(t, pool, "never@example.com", old, false, false)
	recent := insertUser(t, pool, "recent@example.com", now.Add(-6*24*time.Hour), false, false)
	confirmed := insertUser(t, pool, "confirmed@example.com", old, true, false)
	signedIn := insertUser(t, pool, "signed-in@example.com", old, false, true)
	withLiveLink := insertUser(t, pool, "resent@example.com", old, false, false)
	insertOneTimeToken(t, pool, "resent", withLiveLink, now.Add(time.Hour), nil)
	anonymous := exec(t, pool, `
		INSERT INTO auth.users (created_at, updated_at, is_anonymous) VALUES ($1, $1, true) RETURNING id::text`, old)
	softDeleted := exec(t, pool, `
		INSERT INTO auth.users (email, created_at, updated_at, deleted_at)
		VALUES ('gone@deleted.invalid', $1, $1, $1) RETURNING id::text`, old)

	result, err := store.Clean(t.Context(), cleanupPolicy)

	require.NoError(t, err)
	assert.Equal(t, int64(1), result.UnconfirmedUsers)
	assert.False(t, exists(t, pool, `SELECT FROM auth.users WHERE id = $1::uuid`, unconfirmed))
	for _, id := range []string{recent, confirmed, signedIn, withLiveLink, anonymous, softDeleted} {
		assert.True(t, exists(t, pool, `SELECT FROM auth.users WHERE id = $1::uuid`, id), id)
	}
}

func TestCleanKeepsUnconfirmedAccountsWithoutRetention(t *testing.T) {
	store, pool := newStoreWithPool(t)
	unconfirmed := insertUser(t, pool, "never@example.com", now.Add(-365*24*time.Hour), false, false)

	result, err := store.Clean(t.Context(), cleanup.Cleaner{}.Policy(now))

	require.NoError(t, err)
	assert.Zero(t, result.UnconfirmedUsers)
	assert.True(t, exists(t, pool, `SELECT FROM auth.users WHERE id = $1::uuid`, unconfirmed))
}

func TestCleanKeepsUnconfirmedAccountsThatOtherTablesReference(t *testing.T) {
	store, pool := newStoreWithPool(t)
	old := now.Add(-8 * 24 * time.Hour)
	referenced := insertUser(t, pool, "referenced@example.com", old, false, false)
	free := insertUser(t, pool, "free@example.com", old, false, false)
	exec(t, pool, `CREATE TABLE auth.test_profiles (user_id uuid REFERENCES auth.users (id))`)
	exec(t, pool, `INSERT INTO auth.test_profiles VALUES ($1::uuid)`, referenced)

	result, err := store.Clean(t.Context(), cleanupPolicy)

	require.NoError(t, err)
	assert.Equal(t, int64(1), result.UnconfirmedUsers)
	assert.Equal(t, int64(1), result.KeptUnconfirmedUsers)
	assert.True(t, exists(t, pool, `SELECT FROM auth.users WHERE id = $1::uuid`, referenced))
	assert.False(t, exists(t, pool, `SELECT FROM auth.users WHERE id = $1::uuid`, free))
}
