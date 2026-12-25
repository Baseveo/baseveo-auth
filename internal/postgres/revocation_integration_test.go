//go:build integration

package postgres_test

import (
	"context"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/baseveo/baseveo-auth/internal/account"
	"github.com/baseveo/baseveo-auth/internal/postgres"
)

func openSessionCount(t *testing.T, pool *pgxpool.Pool, userID string) int {
	t.Helper()
	var count int
	require.NoError(t, pool.QueryRow(t.Context(), "SELECT count(*) FROM auth.sessions WHERE user_id = $1::uuid AND revoked_at IS NULL", userID).Scan(&count))
	return count
}

// TestNoSignInUnderWayEscapesARevocation starts sessions for sign-ins that read the user before the
// sessions were ended, at the same moment as that end, on two instances.
func TestNoSignInUnderWayEscapesARevocation(t *testing.T) {
	store, pool := newStoreAndPool(t)
	other := newOtherStore(t)
	user, keptSessionID := createUserWithSession(t, store)
	tests := []struct {
		name     string
		wantOpen int
		end      func() error
	}{
		{name: "others", wantOpen: 1, end: func() error { return other.RevokeOtherSessions(t.Context(), user.ID, keptSessionID, now) }},
		{name: "password", wantOpen: 1, end: func() error {
			_, err := other.ChangePassword(t.Context(), account.PasswordChange{UserID: user.ID, PasswordHash: "new", SessionID: keptSessionID, ChangedAt: now})
			return err
		}},
		{name: "account update", end: func() error {
			_, err := other.UpdateUser(t.Context(), user.ID, func(stored *account.StoredUser) error {
				stored.EndSessions = true
				return nil
			}, now)
			return err
		}},
		{name: "all", end: func() error { return other.RevokeAllSessions(t.Context(), user.ID, now) }},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			for round := range 25 {
				before, err := store.FindUserByID(t.Context(), user.ID)
				require.NoError(t, err)
				newSession := account.NewSession{UserID: user.ID, SessionEpoch: before.SessionEpoch, CreatedAt: now, Method: account.MethodPassword}

				var group sync.WaitGroup
				var endErr error
				failures := make([]error, 6)
				group.Go(func() { endErr = test.end() })
				for index := range failures {
					group.Go(func() {
						if index%2 == 0 {
							_, failures[index] = store.StartSession(t.Context(), newSession)
							return
						}
						failures[index] = store.StartApplicationSession(t.Context(), account.NewApplicationSession{
							NewSession: newSession, Application: "web", ExpiresAt: now.Add(time.Hour),
							CredentialHash: credentialHash(test.name + strconv.Itoa(round) + "-" + strconv.Itoa(index)),
						})
					})
				}
				group.Wait()

				require.NoError(t, endErr)
				for _, err := range failures {
					if err != nil {
						require.ErrorIs(t, err, account.ErrSessionRevoked)
					}
				}
				require.Equal(t, test.wantOpen, openSessionCount(t, pool, user.ID))
			}
		})
	}
}

func TestAnAccountUpdateEndsTheSessionsInItsTransaction(t *testing.T) {
	store, pool := newStoreAndPool(t)
	user, _ := createUserWithSession(t, store)

	_, refused := store.UpdateUser(t.Context(), user.ID, func(stored *account.StoredUser) error {
		stored.EndSessions = true
		return account.ErrEmailTaken
	}, now)
	openAfterRefusal := openSessionCount(t, pool, user.ID)
	updated, err := store.UpdateUser(t.Context(), user.ID, func(stored *account.StoredUser) error {
		stored.EndSessions = true
		return nil
	}, now)

	require.ErrorIs(t, refused, account.ErrEmailTaken)
	assert.Equal(t, 1, openAfterRefusal)
	require.NoError(t, err)
	assert.Zero(t, openSessionCount(t, pool, user.ID))
	assert.Equal(t, user.SessionEpoch+1, updated.SessionEpoch)
}

func TestOpenCredentialsListsOnlyThoseStillAccepted(t *testing.T) {
	store, pool := newStoreAndPool(t)
	start := func(email, name string, expiresAt time.Time) (string, string) {
		user, err := store.CreateUser(t.Context(), account.NewUser{Email: email, CreatedAt: now, Provider: account.EmailProvider})
		require.NoError(t, err)
		require.NoError(t, store.StartApplicationSession(t.Context(), account.NewApplicationSession{
			NewSession:  account.NewSession{UserID: user.ID, CreatedAt: now, Method: account.MethodPassword},
			Application: "web", ExpiresAt: expiresAt, CredentialHash: credentialHash(name),
		}))
		return user.ID, findCredential(t, store, name).ID
	}
	// The function reads the database's clock.
	later := time.Now().Add(time.Hour)
	_, open := start("open@example.com", "open", later)
	_, revoked := start("revoked@example.com", "revoked", later)
	_, expired := start("expired@example.com", "expired", time.Now().Add(-time.Second))
	bannedUser, banned := start("banned@example.com", "banned", later)
	unbannedUser, unbanned := start("unbanned@example.com", "unbanned", later)
	deletedUser, deleted := start("deleted@example.com", "deleted", later)
	_, elevatedFrom := start("elevated@example.com", "elevated from", later)
	require.NoError(t, elevateCredential(t, store, elevatedFrom, "elevated"))
	elevated := findCredential(t, store, "elevated").ID
	require.NoError(t, store.ActivateCredential(t.Context(), elevated, now))
	changedUser, changedFrom := start("changed@example.com", "changed from", later)
	_, err := store.ChangePassword(t.Context(), account.PasswordChange{
		UserID: changedUser, PasswordHash: "new", SessionID: findCredential(t, store, "changed from").Session.ID, ChangedAt: now,
		CredentialID: changedFrom, NewCredentialHash: credentialHash("changed"),
	})
	require.NoError(t, err)
	changed := findCredential(t, store, "changed").ID
	require.NoError(t, store.RevokeSession(t.Context(), findCredential(t, store, "revoked").Session.ID, now))
	exec(t, pool, "UPDATE auth.users SET banned_until = $2 WHERE id = $1::uuid", bannedUser, later)
	exec(t, pool, "UPDATE auth.users SET banned_until = $2 WHERE id = $1::uuid", unbannedUser, time.Now().Add(-time.Second))
	exec(t, pool, "UPDATE auth.users SET deleted_at = $2 WHERE id = $1::uuid", deletedUser, now)
	unknown := "00000000-0000-4000-8000-000000000000"

	rows, err := pool.Query(t.Context(), "SELECT id::text FROM auth.open_credentials($1::uuid[]) AS id",
		[]string{open, revoked, expired, banned, unbanned, deleted, elevatedFrom, elevated, changedFrom, changed, unknown})
	require.NoError(t, err)
	listed := []string{}
	for rows.Next() {
		var id string
		require.NoError(t, rows.Scan(&id))
		listed = append(listed, id)
	}

	require.NoError(t, rows.Err())
	assert.ElementsMatch(t, []string{open, unbanned, elevated, changed}, listed)
}

func TestOnlyRealtimeMayListOpenCredentials(t *testing.T) {
	_, pool := newStoreAndPool(t)
	exec(t, pool, "DROP SCHEMA auth CASCADE")
	exec(t, pool, "CREATE ROLE baseveo_realtime")
	exec(t, pool, "CREATE ROLE baseveo_other_service")
	t.Cleanup(func() {
		for _, statement := range []string{"DROP OWNED BY baseveo_realtime, baseveo_other_service", "DROP ROLE baseveo_realtime, baseveo_other_service"} {
			_, err := pool.Exec(context.WithoutCancel(t.Context()), statement)
			assert.NoError(t, err)
		}
	})
	require.NoError(t, postgres.Migrate(t.Context(), pool))
	as := func(role, query string) error {
		connection, err := pool.Acquire(t.Context())
		require.NoError(t, err)
		defer connection.Release()
		_, err = connection.Exec(t.Context(), "SET ROLE "+role)
		require.NoError(t, err)
		_, queryErr := connection.Exec(t.Context(), query)
		_, err = connection.Exec(t.Context(), "RESET ROLE")
		require.NoError(t, err)
		return queryErr
	}
	call := "SELECT * FROM auth.open_credentials(ARRAY[gen_random_uuid()])"

	require.NoError(t, as("baseveo_realtime", call))
	require.ErrorContains(t, as("baseveo_other_service", call), "permission denied")
	for _, table := range []string{"sessions", "users", "session_credentials", "refresh_tokens"} {
		require.ErrorContains(t, as("baseveo_realtime", "SELECT * FROM auth."+table), "permission denied")
	}
	require.ErrorContains(t, as("baseveo_realtime", "CREATE TABLE auth.extra ()"), "permission denied")
}
