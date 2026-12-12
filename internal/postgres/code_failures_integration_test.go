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
)

// codeLimits are the per-account limits on failed codes, as the service passes them.
var codeLimits = account.CodeLimits{PerCode: 5, PerAccount: 20, Window: 24 * time.Hour}

// failCodes sends count wrong codes for the user, one per second from at onwards. The per-code
// limit stops the saved code after five, so the later failures count for the account only.
func failCodes(t *testing.T, store account.Store, userID string, at time.Time, count int) {
	t.Helper()
	for attempt := range count {
		_, err := store.UseOneTimeCode(t.Context(), userID, account.PurposeMagicLink, codeHash("000000"), at.Add(time.Duration(attempt)*time.Second), codeLimits)
		require.ErrorIs(t, err, account.ErrInvalidLink)
	}
}

func TestAnAccountRefusesCodesAfterTwentyFailuresInADay(t *testing.T) {
	store := newStore(t)
	user, _ := createUserWithSession(t, store)
	failCodes(t, store, user.ID, now, 20)
	saveTokenWithCode(t, store, user.ID, "123456")

	_, err := store.UseOneTimeCode(t.Context(), user.ID, account.PurposeMagicLink, codeHash("123456"), now.Add(time.Minute), codeLimits)

	var limitError *account.TooManyCodeAttemptsError
	require.ErrorAs(t, err, &limitError)
	assert.Equal(t, 24*time.Hour-time.Minute, limitError.RetryAfter)
}

func TestFailedCodesOlderThanADayNoLongerCount(t *testing.T) {
	store := newStore(t)
	user, _ := createUserWithSession(t, store)
	failCodes(t, store, user.ID, now.Add(-25*time.Hour), 20)
	saveTokenWithCode(t, store, user.ID, "123456")

	_, err := store.UseOneTimeCode(t.Context(), user.ID, account.PurposeMagicLink, codeHash("123456"), now, codeLimits)

	require.NoError(t, err)
}

func TestConcurrentWrongCodesNeverPassTheAccountLimit(t *testing.T) {
	store := newStore(t)
	user, _ := createUserWithSession(t, store)
	failCodes(t, store, user.ID, now, 15)

	var (
		group  sync.WaitGroup
		mutex  sync.Mutex
		wrongs int
	)
	for range 20 {
		group.Go(func() {
			_, err := store.UseOneTimeCode(t.Context(), user.ID, account.PurposeMagicLink, codeHash("000000"), now.Add(time.Minute), codeLimits)
			if errors.Is(err, account.ErrInvalidLink) {
				mutex.Lock()
				wrongs++
				mutex.Unlock()
			}
		})
	}
	group.Wait()

	assert.Equal(t, 5, wrongs)
}
