//go:build integration

package postgres_test

import (
	crypto "crypto/rand"
	"math/rand/v2"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/baseveo/baseveo-auth/internal/accesstoken"
	"github.com/baseveo/baseveo-auth/internal/account"
	"github.com/baseveo/baseveo-auth/internal/password"
	"github.com/baseveo/baseveo-auth/internal/postgres"
	basetoken "github.com/baseveo/baseveo-go/accesstoken"
)

const refreshPassword = "correct horse battery staple"

// newRefreshService returns a service on store, as one instance of auth would run it.
func newRefreshService(t *testing.T, store *postgres.Store) (*account.Service, *accesstoken.Issuer) {
	t.Helper()
	clock := func() time.Time { return now }
	signingKey, err := basetoken.GenerateKey(rand.NewChaCha8([32]byte{9}))
	require.NoError(t, err)
	accessTokens, err := accesstoken.NewIssuer(signingKey, nil, "test", time.Hour, clock)
	require.NoError(t, err)
	service, err := account.NewService(account.Dependencies{
		Store:                store,
		PasswordHasher:       password.NewHasher(password.Parameters{Memory: 64, Iterations: 1, Parallelism: 1, SaltLength: 16, KeyLength: 32}, crypto.Reader, 4),
		AccessTokens:         accessTokens,
		RefreshTokenLifetime: time.Hour,
		Now:                  clock,
		Random:               crypto.Reader,
	})
	require.NoError(t, err)
	return service, accessTokens
}

// newOtherStore returns a store with its own connections to the same database.
func newOtherStore(t *testing.T) *postgres.Store {
	t.Helper()
	pool, err := pgxpool.New(t.Context(), os.Getenv(databaseURLVariable))
	require.NoError(t, err)
	t.Cleanup(pool.Close)
	return postgres.NewStore(pool)
}

func signUpForRefresh(t *testing.T, service *account.Service) account.SignedIn {
	t.Helper()
	signedUp, err := service.SignUp(t.Context(), "alice@example.com", refreshPassword, nil, "")
	require.NoError(t, err)
	require.NotNil(t, signedUp.Session)
	return *signedUp.Session
}

func TestARefreshThatCannotStoreTheNextTokenKeepsTheCurrentOne(t *testing.T) {
	store, pool := newStoreAndPool(t)
	service, _ := newRefreshService(t, store)
	signedIn := signUpForRefresh(t, service)
	_, err := pool.Exec(t.Context(), `
		CREATE FUNCTION auth.fail() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'disk full'; END $$;
		CREATE TRIGGER fail BEFORE INSERT ON auth.refresh_tokens FOR EACH ROW EXECUTE FUNCTION auth.fail();`)
	require.NoError(t, err)

	_, failedErr := service.Refresh(t.Context(), signedIn.RefreshToken)
	_, err = pool.Exec(t.Context(), "DROP TRIGGER fail ON auth.refresh_tokens")
	require.NoError(t, err)
	_, retryErr := service.Refresh(t.Context(), signedIn.RefreshToken)

	require.Error(t, failedErr)
	require.NotErrorIs(t, failedErr, account.ErrInvalidRefreshToken)
	require.NoError(t, retryErr)
}

func TestConcurrentRefreshesOfOneTokenIssueOneSuccessorAndEndTheSession(t *testing.T) {
	const attempts = 100
	firstInstance, _ := newRefreshService(t, newStore(t))
	secondInstance, _ := newRefreshService(t, newOtherStore(t))
	signedIn := signUpForRefresh(t, firstInstance)

	var group sync.WaitGroup
	results, failures := make([]account.SignedIn, attempts), make([]error, attempts)
	for index := range attempts {
		service := firstInstance
		if index%2 == 1 {
			service = secondInstance
		}
		group.Go(func() { results[index], failures[index] = service.Refresh(t.Context(), signedIn.RefreshToken) })
	}
	group.Wait()

	var successors []string
	for index, err := range failures {
		if err == nil {
			successors = append(successors, results[index].RefreshToken)
			continue
		}
		require.ErrorIs(t, err, account.ErrRefreshTokenReplayed)
	}
	require.Len(t, successors, 1)
	_, err := firstInstance.Refresh(t.Context(), successors[0])
	require.ErrorIs(t, err, account.ErrSessionRevoked)
}

func TestNoTokenSurvivesASignOutThatRacesARefresh(t *testing.T) {
	store := newStore(t)
	service, accessTokens := newRefreshService(t, store)
	otherInstance, _ := newRefreshService(t, newOtherStore(t))
	signUpForRefresh(t, service)

	for range 50 {
		signedIn, err := service.SignInWithPassword(t.Context(), "alice@example.com", refreshPassword)
		require.NoError(t, err)
		claims, err := accessTokens.Verify(signedIn.AccessToken)
		require.NoError(t, err)

		var (
			group                  sync.WaitGroup
			refreshed              account.SignedIn
			refreshErr, signOutErr error
		)
		group.Go(func() { refreshed, refreshErr = service.Refresh(t.Context(), signedIn.RefreshToken) })
		group.Go(func() {
			signOutErr = otherInstance.SignOut(t.Context(), claims.Subject, claims.SessionID, account.SignOutLocal)
		})
		group.Wait()

		require.NoError(t, signOutErr)
		if refreshErr != nil {
			require.ErrorIs(t, refreshErr, account.ErrSessionRevoked)
			continue
		}
		_, err = service.Refresh(t.Context(), refreshed.RefreshToken)
		require.ErrorIs(t, err, account.ErrSessionRevoked)
	}
}

func TestABannedOrDeletedUserCannotRefreshBeforeTheirSessionsEnd(t *testing.T) {
	for _, column := range []string{"banned_until", "deleted_at"} {
		t.Run(column, func(t *testing.T) {
			store, pool := newStoreAndPool(t)
			service, _ := newRefreshService(t, store)
			signedIn := signUpForRefresh(t, service)
			_, err := pool.Exec(t.Context(), "UPDATE auth.users SET "+column+" = $1", now.Add(time.Hour))
			require.NoError(t, err)

			_, err = service.Refresh(t.Context(), signedIn.RefreshToken)

			require.ErrorIs(t, err, account.ErrSessionRevoked)
			var tokens int
			require.NoError(t, pool.QueryRow(t.Context(), "SELECT count(*) FROM auth.refresh_tokens").Scan(&tokens))
			assert.Equal(t, 1, tokens)
		})
	}
}
