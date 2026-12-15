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
	"github.com/baseveo/baseveo-auth/internal/postgres"
)

// passwordLimit is the per-address limit on failed password sign-ins, as the service passes it.
var passwordLimit = account.FailureLimit{Maximum: 10, Window: 15 * time.Minute}

func reservePasswordAttempts(t *testing.T, store *postgres.Store, email string, at time.Time, count int) {
	t.Helper()
	for attempt := range count {
		require.NoError(t, store.ReservePasswordAttempt(t.Context(), email, at.Add(time.Duration(attempt)*time.Second), passwordLimit))
	}
}

func TestAnAddressIsRefusedAfterTenFailedSignInsInTheStore(t *testing.T) {
	store := newStore(t)
	reservePasswordAttempts(t, store, "nobody@example.com", now, 10)

	err := store.ReservePasswordAttempt(t.Context(), "nobody@example.com", now.Add(time.Minute), passwordLimit)

	var limitError *account.AttemptLimitError
	require.ErrorAs(t, err, &limitError)
	require.ErrorIs(t, err, account.ErrTooManySignInAttempts)
	assert.Equal(t, 14*time.Minute, limitError.RetryAfter)
}

func TestFailedSignInsOlderThanTheWindowNoLongerCount(t *testing.T) {
	store := newStore(t)
	reservePasswordAttempts(t, store, "alice@example.com", now, 10)

	err := store.ReservePasswordAttempt(t.Context(), "alice@example.com", now.Add(16*time.Minute), passwordLimit)

	require.NoError(t, err)
}

func TestClearingFailedSignInsLetsTheAddressSignInAgain(t *testing.T) {
	store := newStore(t)
	reservePasswordAttempts(t, store, "alice@example.com", now, 10)
	require.NoError(t, store.ClearPasswordFailures(t.Context(), "alice@example.com"))

	err := store.ReservePasswordAttempt(t.Context(), "alice@example.com", now.Add(time.Minute), passwordLimit)

	require.NoError(t, err)
}

func TestConcurrentSignInsNeverPassTheAddressLimit(t *testing.T) {
	store := newStore(t)
	reservePasswordAttempts(t, store, "alice@example.com", now, 5)

	var (
		group    sync.WaitGroup
		mutex    sync.Mutex
		reserved int
	)
	for range 20 {
		group.Go(func() {
			err := store.ReservePasswordAttempt(t.Context(), "alice@example.com", now.Add(time.Minute), passwordLimit)
			if !errors.Is(err, account.ErrTooManySignInAttempts) {
				mutex.Lock()
				reserved++
				mutex.Unlock()
			}
		})
	}
	group.Wait()

	assert.Equal(t, 5, reserved)
}
