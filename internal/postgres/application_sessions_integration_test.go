//go:build integration

package postgres_test

import (
	"crypto/sha256"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/baseveo/baseveo-auth/internal/account"
	"github.com/baseveo/baseveo-auth/internal/postgres"
)

func credentialHash(value string) []byte {
	sum := sha256.Sum256([]byte(value))
	return sum[:]
}

// startApplicationSession opens a session of the user whose first credential is named name.
func startApplicationSession(t *testing.T, store *postgres.Store, userID, name string) account.CheckedCredential {
	t.Helper()
	user, err := store.FindUserByID(t.Context(), userID)
	require.NoError(t, err)
	require.NoError(t, store.StartApplicationSession(t.Context(), account.NewApplicationSession{
		NewSession:  account.NewSession{UserID: userID, SessionEpoch: user.SessionEpoch, CreatedAt: now, Method: account.MethodPassword},
		Application: "web", ExpiresAt: now.Add(24 * time.Hour), CredentialHash: credentialHash(name),
	}))
	return findCredential(t, store, name)
}

func findCredential(t *testing.T, store *postgres.Store, name string) account.CheckedCredential {
	t.Helper()
	found, err := store.FindCredential(t.Context(), credentialHash(name))
	require.NoError(t, err)
	return found
}

func elevateCredential(t *testing.T, store *postgres.Store, credentialID, name string) error {
	t.Helper()
	_, err := store.ElevateCredential(t.Context(), account.CredentialElevation{
		CredentialID: credentialID, Hash: credentialHash(name),
		Method: account.AuthenticationMethod{Method: account.MethodTOTP, Timestamp: now.Add(time.Minute)},
	})
	return err
}

func TestAnApplicationSessionIsReadWithItsUser(t *testing.T) {
	store := newStore(t)
	user, _ := createUserWithSession(t, store)

	first := startApplicationSession(t, store, user.ID, "first")

	assert.NotEmpty(t, first.ID)
	assert.Equal(t, user.ID, first.User.ID)
	assert.Equal(t, "alice@example.com", first.User.Email)
	assert.Equal(t, "web", first.Application)
	assert.Equal(t, account.AAL1, first.Session.AAL)
	assert.Equal(t, []account.AuthenticationMethod{{Method: account.MethodPassword, Timestamp: now}}, first.Session.Methods)
	assert.False(t, first.Waiting || first.Replaced || first.Revoked)
	assert.True(t, now.Equal(first.LastUsedAt))
	assert.True(t, now.Add(24*time.Hour).Equal(first.ExpiresAt))
	_, err := store.FindCredential(t.Context(), credentialHash("never issued"))
	require.ErrorIs(t, err, account.ErrUnknownSession)
}

func TestAnElevatedCredentialReplacesTheOldOneAtItsFirstUse(t *testing.T) {
	store := newStore(t)
	user, _ := createUserWithSession(t, store)
	first := startApplicationSession(t, store, user.ID, "first")
	require.NoError(t, elevateCredential(t, store, first.ID, "lost"))
	require.NoError(t, elevateCredential(t, store, first.ID, "elevated"))

	before := findCredential(t, store, "first")
	elevated := findCredential(t, store, "elevated")
	require.NoError(t, store.ActivateCredential(t.Context(), elevated.ID, now))
	require.NoError(t, store.ActivateCredential(t.Context(), elevated.ID, now), "a second first use changes nothing")

	assert.False(t, before.Replaced)
	assert.Equal(t, account.AAL1, before.Session.AAL)
	assert.True(t, elevated.Waiting)
	assert.Equal(t, account.AAL2, elevated.Session.AAL)
	assert.Len(t, elevated.Session.Methods, 2)
	assert.True(t, findCredential(t, store, "lost").Replaced)
	assert.True(t, findCredential(t, store, "first").Replaced)
	assert.False(t, findCredential(t, store, "elevated").Waiting)
	require.ErrorIs(t, elevateCredential(t, store, first.ID, "too late"), account.ErrCredentialReplaced)
	require.ErrorIs(t, store.ActivateCredential(t.Context(), findCredential(t, store, "lost").ID, now), account.ErrCredentialReplaced)
}

func TestTheFreshProofBelongsToItsCredential(t *testing.T) {
	store := newStore(t)
	user, _ := createUserWithSession(t, store)
	first := startApplicationSession(t, store, user.ID, "first")
	require.NoError(t, elevateCredential(t, store, first.ID, "elevated"))
	elevated := findCredential(t, store, "elevated")

	require.ErrorIs(t, store.UseCredentialReauthentication(t.Context(), user.ID, first.ID, now), account.ErrReauthenticationNeeded)
	require.ErrorIs(t, store.UseCredentialReauthentication(t.Context(), user.ID, elevated.ID, now.Add(2*time.Minute)), account.ErrReauthenticationNeeded)
	require.NoError(t, store.UseCredentialReauthentication(t.Context(), user.ID, elevated.ID, now))
	require.ErrorIs(t, store.UseCredentialReauthentication(t.Context(), user.ID, elevated.ID, now), account.ErrReauthenticationNeeded)
}

func TestAPasswordChangeIsOneTransaction(t *testing.T) {
	store := newStore(t)
	user, browserSessionID := createUserWithSession(t, store)
	browserToken := saveRefreshToken(t, store, browserSessionID, "browser")
	first := startApplicationSession(t, store, user.ID, "first")
	require.NoError(t, elevateCredential(t, store, first.ID, "waiting"))
	change := account.PasswordChange{
		UserID: user.ID, PasswordHash: "new hash", SessionID: first.Session.ID, ChangedAt: now,
		CredentialID: first.ID, NewCredentialHash: credentialHash("changed"),
	}

	failing := change
	failing.NewCredentialHash = credentialHash("waiting") // already stored: the last step fails
	_, failedErr := store.ChangePassword(t.Context(), failing)
	unchanged, err := store.FindUserByEmail(t.Context(), "alice@example.com")
	require.NoError(t, err)
	stillOpen := findCredential(t, store, "first")
	expiresAt, changedErr := store.ChangePassword(t.Context(), change)
	changed, err := store.FindUserByEmail(t.Context(), "alice@example.com")
	require.NoError(t, err)

	require.Error(t, failedErr)
	assert.Equal(t, "hash", unchanged.PasswordHash)
	assert.False(t, stillOpen.Replaced)
	require.NoError(t, changedErr)
	assert.True(t, first.ExpiresAt.Equal(expiresAt))
	assert.Equal(t, "new hash", changed.PasswordHash)
	assert.True(t, findCredential(t, store, "first").Replaced)
	assert.True(t, findCredential(t, store, "waiting").Replaced)
	inUse := findCredential(t, store, "changed")
	assert.False(t, inUse.Waiting || inUse.Replaced || inUse.Revoked)
	used, err := useRefreshToken(t, store, browserToken)
	require.NoError(t, err)
	assert.True(t, used.SessionRevoked)
}

func TestSimultaneousUsesWriteTheLastUseOnce(t *testing.T) {
	store, pool := newStoreAndPool(t)
	user, _ := createUserWithSession(t, store)
	session := startApplicationSession(t, store, user.ID, "first").Session
	_, err := pool.Exec(t.Context(), `
		CREATE TABLE auth.writes (at timestamptz);
		CREATE FUNCTION auth.count_writes() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN INSERT INTO auth.writes VALUES (now()); RETURN NEW; END $$;
		CREATE TRIGGER count_writes AFTER UPDATE ON auth.sessions FOR EACH ROW EXECUTE FUNCTION auth.count_writes();`)
	require.NoError(t, err)
	at := now.Add(account.SessionActivityInterval)

	var group sync.WaitGroup
	failures := make([]error, 100)
	for index := range failures {
		group.Go(func() { failures[index] = store.RecordSessionUse(t.Context(), session.ID, at, now) })
	}
	group.Wait()

	for _, err := range failures {
		require.NoError(t, err)
	}
	var writes int
	require.NoError(t, pool.QueryRow(t.Context(), "SELECT count(*) FROM auth.writes").Scan(&writes))
	assert.Equal(t, 1, writes)
	assert.True(t, at.Equal(findCredential(t, store, "first").LastUsedAt))
}

func TestRecordingAUseDoesNotWaitForTheSession(t *testing.T) {
	store, pool := newStoreAndPool(t)
	user, _ := createUserWithSession(t, store)
	session := startApplicationSession(t, store, user.ID, "first").Session
	holder, err := pool.Begin(t.Context())
	require.NoError(t, err)
	defer func() { _ = holder.Rollback(t.Context()) }()
	_, err = holder.Exec(t.Context(), "UPDATE auth.sessions SET revoked_at = $2 WHERE id = $1::uuid", session.ID, now)
	require.NoError(t, err)

	done := make(chan error, 1)
	go func() {
		done <- store.RecordSessionUse(t.Context(), session.ID, now.Add(time.Hour), now.Add(time.Hour))
	}()

	select {
	case err := <-done:
		require.NoError(t, err)
	case <-time.After(5 * time.Second):
		t.Fatal("the request waited for another one that holds the session")
	}
}

// TestCredentialRaces runs what two browsers' tabs and a sign-out can do at the same moment, on
// two instances, and checks that the session ends in one consistent state.
func TestCredentialRaces(t *testing.T) {
	store, pool := newStoreAndPool(t)
	other := newOtherStore(t)
	user, _ := createUserWithSession(t, store)

	for round := range 30 {
		prefix := strconv.Itoa(round)
		first := startApplicationSession(t, store, user.ID, prefix)
		require.NoError(t, elevateCredential(t, store, first.ID, prefix+"waiting"))
		waiting := findCredential(t, store, prefix+"waiting")
		signsOut := round%2 == 0

		var group sync.WaitGroup
		failures := make([]error, 5)
		group.Go(func() { failures[0] = elevateCredential(t, store, first.ID, prefix+"a") })
		group.Go(func() { failures[1] = elevateCredential(t, other, first.ID, prefix+"b") })
		group.Go(func() { failures[2] = store.ActivateCredential(t.Context(), waiting.ID, now) })
		group.Go(func() { failures[3] = other.ActivateCredential(t.Context(), waiting.ID, now) })
		if signsOut {
			group.Go(func() { failures[4] = other.RevokeSession(t.Context(), first.Session.ID, now) })
		}
		group.Wait()

		require.NoError(t, failures[4])
		for _, err := range failures[:4] {
			// The session was signed out, or the credential replaced, first.
			if err != nil {
				require.ErrorIs(t, err, account.ErrInvalidSession)
			}
		}
		var inUse, waitingCount int
		require.NoError(t, pool.QueryRow(t.Context(), `
			SELECT count(*) FILTER (WHERE first_used_at IS NOT NULL), count(*) FILTER (WHERE first_used_at IS NULL)
			FROM auth.session_credentials WHERE session_id = $1::uuid AND replaced_at IS NULL`, first.Session.ID).Scan(&inUse, &waitingCount))
		assert.Equal(t, 1, inUse)
		assert.LessOrEqual(t, waitingCount, 1)
		if signsOut {
			assert.True(t, findCredential(t, store, prefix).Revoked)
			require.ErrorIs(t, elevateCredential(t, store, first.ID, prefix+"after"), account.ErrInvalidSession)
		}
	}
}

func TestNoCheckAcceptsASessionAfterItsSignOut(t *testing.T) {
	store := newStore(t)
	service, _ := newRefreshService(t, store)
	otherInstance, _ := newRefreshService(t, newOtherStore(t))
	signUpForRefresh(t, service)
	application := service.ForApplication("web")

	for range 10 {
		signedIn, err := application.SignInWithPassword(t.Context(), "alice@example.com", refreshPassword)
		require.NoError(t, err)
		credential := signedIn.ApplicationSession.Credential
		claims, err := service.CheckSession(t.Context(), "web", credential)
		require.NoError(t, err)

		var group sync.WaitGroup
		signedOut := make(chan struct{})
		early, late := make([]error, 50), make([]error, 50)
		for index := range early {
			group.Go(func() { _, early[index] = service.CheckSession(t.Context(), "web", credential) })
			group.Go(func() {
				<-signedOut
				_, late[index] = otherInstance.CheckSession(t.Context(), "web", credential)
			})
		}
		signOutErr := service.SignOut(t.Context(), claims.Subject, claims.SessionID, account.SignOutLocal)
		close(signedOut)
		group.Wait()

		require.NoError(t, signOutErr)
		for index := range late {
			require.ErrorIs(t, late[index], account.ErrApplicationSessionEnded)
			if early[index] != nil {
				require.ErrorIs(t, early[index], account.ErrApplicationSessionEnded)
			}
		}
	}
}

func TestTheMigrationKeepsExistingSessions(t *testing.T) {
	_, pool := newStoreAndPool(t)
	_, err := pool.Exec(t.Context(), "DROP SCHEMA auth CASCADE")
	require.NoError(t, err)
	migrateUpTo(t, pool,
		"0001_accounts.sql",
		"0002_emails.sql",
		"0003_magic_links.sql",
		"0004_oauth.sql",
		"0005_account_details.sql",
		"0006_mfa_and_anonymous.sql",
		"0007_oauth_nonce.sql",
		"0008_mfa_recovery_codes.sql",
		"0009_cleanup_indexes.sql",
		"0010_code_failures.sql",
		"0011_factor_failures.sql",
		"0012_password_failures.sql",
		"0013_reauthentication.sql",
		"0014_mfa_key_ids.sql",
		"0015_email_deliveries.sql",
	)
	var sessionID string
	require.NoError(t, pool.QueryRow(t.Context(), `
		WITH alice AS (INSERT INTO auth.users (email, created_at, updated_at) VALUES ('alice@example.com', $1, $1) RETURNING id)
		INSERT INTO auth.sessions (user_id, created_at) SELECT id, $1 FROM alice RETURNING id::text`, now).Scan(&sessionID))

	require.NoError(t, postgres.Migrate(t.Context(), pool))

	store := postgres.NewStore(pool)
	used, err := useRefreshToken(t, store, saveRefreshToken(t, store, sessionID, "token"))
	require.NoError(t, err)
	assert.Equal(t, sessionID, used.Session.ID)
	assert.False(t, used.SessionRevoked)
}

// TestPasswordChangesAndSignOutsDoNotBlockEachOther runs changes that lock several sessions of one
// user at once: without a common order, PostgreSQL would cancel one of them as a deadlock.
func TestPasswordChangesAndSignOutsDoNotBlockEachOther(t *testing.T) {
	store := newStore(t)
	other := newOtherStore(t)
	user, _ := createUserWithSession(t, store)

	for round := range 40 {
		prefix := strconv.Itoa(round)
		sessions := make([]account.CheckedCredential, 10)
		for index := range sessions {
			sessions[index] = startApplicationSession(t, store, user.ID, prefix+"-"+strconv.Itoa(index))
		}
		// The oldest one, which a sign-out could lock first and the change last.
		changed := sessions[0]

		var group sync.WaitGroup
		var changeErr, globalErr, othersErr error
		group.Go(func() {
			_, changeErr = store.ChangePassword(t.Context(), account.PasswordChange{
				UserID: user.ID, PasswordHash: "hash " + prefix, SessionID: changed.Session.ID, ChangedAt: now,
				CredentialID: changed.ID, NewCredentialHash: credentialHash(prefix + "changed"),
			})
		})
		group.Go(func() { globalErr = other.RevokeAllSessions(t.Context(), user.ID, now) })
		group.Go(func() { othersErr = other.RevokeOtherSessions(t.Context(), user.ID, sessions[5].Session.ID, now) })
		group.Wait()

		require.NoError(t, globalErr)
		require.NoError(t, othersErr)
		if changeErr != nil {
			require.ErrorIs(t, changeErr, account.ErrApplicationSessionEnded)
		}
	}
}
