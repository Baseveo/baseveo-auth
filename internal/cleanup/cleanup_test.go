package cleanup_test

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/baseveo/baseveo-auth/internal/cleanup"
)

var now = time.Date(2026, time.December, 10, 12, 0, 0, 0, time.UTC)

type fakeStore struct {
	mutex    sync.Mutex
	policies []cleanup.Policy
	err      error
}

func (store *fakeStore) Clean(_ context.Context, policy cleanup.Policy) (cleanup.Result, error) {
	store.mutex.Lock()
	defer store.mutex.Unlock()
	store.policies = append(store.policies, policy)
	return cleanup.Result{RefreshTokens: 1}, store.err
}

func (store *fakeStore) runs() int {
	store.mutex.Lock()
	defer store.mutex.Unlock()
	return len(store.policies)
}

func TestPolicyKeepsEndedRowsForTheGracePeriod(t *testing.T) {
	cleaner := cleanup.Cleaner{UnconfirmedUserRetention: 7 * 24 * time.Hour}

	policy := cleaner.Policy(now)

	assert.Equal(t, cleanup.Policy{
		Now:                      now,
		EndedBefore:              now.Add(-24 * time.Hour),
		UnconfirmedCreatedBefore: now.Add(-7 * 24 * time.Hour),
	}, policy)
}

func TestPolicyKeepsUnconfirmedUsersWithoutRetention(t *testing.T) {
	cleaner := cleanup.Cleaner{}

	policy := cleaner.Policy(now)

	assert.True(t, policy.UnconfirmedCreatedBefore.IsZero())
	assert.Equal(t, now.Add(-cleanup.Grace), policy.EndedBefore)
}

func TestRunOnceUsesTheCurrentTime(t *testing.T) {
	store := &fakeStore{}
	cleaner := cleanup.Cleaner{Store: store, Now: func() time.Time { return now }}

	cleaner.RunOnce(t.Context())

	require.Len(t, store.policies, 1)
	assert.Equal(t, now, store.policies[0].Now)
}

func TestRunOnceSurvivesAFailure(t *testing.T) {
	store := &fakeStore{err: errors.New("database down")}
	cleaner := cleanup.Cleaner{Store: store, Now: func() time.Time { return now }}

	assert.NotPanics(t, func() { cleaner.RunOnce(t.Context()) })
	assert.Equal(t, 1, store.runs())
}

func TestRunCleansAtOnceThenEveryIntervalUntilCancelled(t *testing.T) {
	store := &fakeStore{}
	cleaner := cleanup.Cleaner{Store: store, Now: func() time.Time { return now }}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})

	go func() {
		cleaner.Run(ctx, time.Millisecond)
		close(done)
	}()
	require.Eventually(t, func() bool { return store.runs() >= 3 }, time.Second, time.Millisecond)
	cancel()

	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("Run did not stop after its context was cancelled")
	}
}
