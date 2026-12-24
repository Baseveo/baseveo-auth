package mailqueue_test

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"math/rand/v2"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/baseveo/baseveo-auth/internal/encryption"
	"github.com/baseveo/baseveo-auth/internal/mail"
	"github.com/baseveo/baseveo-auth/internal/mailqueue"
)

// memoryStore is a mailqueue.Store with the semantics of the Postgres one, whose own tests run
// against a database. It knows no tokens: a link's end is told by obsolete.
type memoryStore struct {
	mutex   sync.Mutex
	entries []*memoryEntry
}

type memoryEntry struct {
	mailqueue.Entry
	status    mailqueue.Status
	reason    string
	next      time.Time
	attempts  int
	uncertain int
	obsolete  bool
}

func (entry *memoryEntry) waiting() bool {
	return entry.status == mailqueue.StatusPending || entry.status == mailqueue.StatusSending
}

func (store *memoryStore) CountWaitingEmails(_ context.Context, atMost int) (int, error) {
	store.mutex.Lock()
	defer store.mutex.Unlock()
	count := 0
	for _, entry := range store.entries {
		if entry.waiting() && count < atMost {
			count++
		}
	}
	return count, nil
}

func (store *memoryStore) AddEmail(_ context.Context, entry mailqueue.Entry) error {
	store.mutex.Lock()
	defer store.mutex.Unlock()
	store.entries = append(store.entries, &memoryEntry{Entry: entry, status: mailqueue.StatusPending, next: entry.CreatedAt})
	return nil
}

func (store *memoryStore) ClaimEmail(_ context.Context, keyID string, now, leaseUntil time.Time, maximumUncertain int) (mailqueue.Claim, bool, error) {
	store.mutex.Lock()
	defer store.mutex.Unlock()
	var due *memoryEntry
	for _, entry := range store.entries {
		lost := entry.status == mailqueue.StatusSending
		if !entry.waiting() || entry.next.After(now) || !entry.ExpiresAt.After(now) || entry.obsolete ||
			entry.KeyID != keyID || (lost && entry.uncertain+1 >= maximumUncertain) {
			continue
		}
		if due == nil || entry.next.Before(due.next) {
			due = entry
		}
	}
	if due == nil {
		return mailqueue.Claim{}, false, nil
	}
	if due.status == mailqueue.StatusSending {
		due.uncertain++
	}
	due.status, due.next = mailqueue.StatusSending, leaseUntil
	due.attempts++
	return mailqueue.Claim{ID: due.ID, Kind: due.Kind, Content: due.Content, Attempt: due.attempts, UncertainAttempts: due.uncertain}, true, nil
}

func (store *memoryStore) RecordEmail(_ context.Context, id string, attempt int, outcome mailqueue.Outcome, _ time.Time) error {
	store.mutex.Lock()
	defer store.mutex.Unlock()
	for _, entry := range store.entries {
		if entry.ID != id || entry.attempts != attempt || entry.status != mailqueue.StatusSending {
			continue
		}
		entry.status, entry.reason, entry.next = outcome.Status, outcome.Reason, outcome.NextAttemptAt
		if outcome.Uncertain {
			entry.uncertain++
		}
	}
	return nil
}

func (store *memoryStore) SettleEmails(_ context.Context, now time.Time, maximumUncertain int) (mailqueue.Settled, error) {
	store.mutex.Lock()
	defer store.mutex.Unlock()
	var settled mailqueue.Settled
	for _, entry := range store.entries {
		lost := entry.status == mailqueue.StatusSending && !entry.next.After(now)
		switch {
		case lost && entry.uncertain+1 >= maximumUncertain:
			entry.status = mailqueue.StatusUncertain
			settled.Uncertain++
		case (lost || entry.status == mailqueue.StatusPending) && (entry.obsolete || !entry.ExpiresAt.After(now)):
			entry.status = mailqueue.StatusExpired
			settled.Expired++
		}
	}
	return settled, nil
}

func (store *memoryStore) EmailStatistics(context.Context) (mailqueue.Statistics, error) {
	store.mutex.Lock()
	defer store.mutex.Unlock()
	statistics := mailqueue.Statistics{Counts: map[mailqueue.Status]int64{}}
	for _, entry := range store.entries {
		statistics.Counts[entry.status]++
		if entry.waiting() && (statistics.OldestWaiting.IsZero() || entry.CreatedAt.Before(statistics.OldestWaiting)) {
			statistics.OldestWaiting = entry.CreatedAt
		}
	}
	return statistics, nil
}

func (store *memoryStore) entry(index int) memoryEntry {
	store.mutex.Lock()
	defer store.mutex.Unlock()
	return *store.entries[index]
}

func (store *memoryStore) makeObsolete(index int) {
	store.mutex.Lock()
	defer store.mutex.Unlock()
	store.entries[index].obsolete = true
}

// scriptedSender answers the attempts with results, in order, then with success. Each attempt
// takes duration, or ends when its context does.
type scriptedSender struct {
	mutex    sync.Mutex
	results  []error
	duration time.Duration
	attempts []time.Time
	messages []mail.Message
	running  int
	most     int
}

func (sender *scriptedSender) Send(ctx context.Context, message mail.Message) error {
	sender.mutex.Lock()
	sender.attempts = append(sender.attempts, time.Now())
	sender.messages = append(sender.messages, message)
	sender.running++
	sender.most = max(sender.most, sender.running)
	var result error
	if len(sender.results) > 0 {
		result, sender.results = sender.results[0], sender.results[1:]
	}
	sender.mutex.Unlock()

	defer func() {
		sender.mutex.Lock()
		defer sender.mutex.Unlock()
		sender.running--
	}()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(sender.duration):
		return result
	}
}

func (sender *scriptedSender) count() int {
	sender.mutex.Lock()
	defer sender.mutex.Unlock()
	return len(sender.attempts)
}

// repeated gives count copies of err.
func repeated(err error, count int) []error {
	errs := make([]error, count)
	for index := range errs {
		errs[index] = err
	}
	return errs
}

var (
	errTransient = &mail.DeliveryError{Result: mail.ResultTransient, Step: "recipient", Code: 450}
	errPermanent = &mail.DeliveryError{Result: mail.ResultPermanent, Step: "recipient", Code: 550}
	errUncertain = &mail.DeliveryError{Result: mail.ResultUncertain, Step: "acceptance", Code: 0}
)

const drain = 5 * time.Second

func newQueue(t *testing.T, store mailqueue.Store, sender mailqueue.Sender) *mailqueue.Queue {
	t.Helper()
	key, err := encryption.DeriveKey("secret", "test")
	require.NoError(t, err)
	return mailqueue.New(mailqueue.Settings{
		Store: store, Sender: sender, Key: key, Concurrency: 2, Limit: 10, Now: time.Now, Random: rand.NewChaCha8([32]byte{1}),
	})
}

// start runs queue and returns what stops it and waits for it.
func start(t *testing.T, queue *mailqueue.Queue) func() {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() {
		defer close(done)
		queue.Run(ctx, drain)
	}()
	return func() {
		cancel()
		<-done
	}
}

func enqueue(t *testing.T, queue *mailqueue.Queue, lifetime time.Duration) {
	t.Helper()
	require.NoError(t, queue.Enqueue(t.Context(), mailqueue.Email{
		UserID: "user", TokenHash: []byte("token"), Kind: "recovery", ExpiresAt: time.Now().Add(lifetime),
		Message: mail.Message{To: "alice@example.com", Subject: "Reset for alice", Body: "code 123456"},
	}))
}

func TestAnAcceptedEmailIsSentAtOnceAndItsContentIsSealedMeanwhile(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		store, sender := &memoryStore{}, &scriptedSender{}
		queue := newQueue(t, store, sender)
		stop := start(t, queue)
		defer stop()
		synctest.Wait()

		enqueue(t, queue, time.Hour)
		synctest.Wait()

		entry := store.entry(0)
		assert.Equal(t, mailqueue.StatusSent, entry.status)
		assert.NotContains(t, string(entry.Content), "alice")
		assert.Equal(t, []mail.Message{{ID: entry.ID, To: "alice@example.com", Subject: "Reset for alice", Body: "code 123456"}}, sender.messages)
	})
}

func TestTheNumberOfSimultaneousAttemptsIsBounded(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		store, sender := &memoryStore{}, &scriptedSender{duration: time.Second}
		queue := newQueue(t, store, sender)
		for range 9 {
			enqueue(t, queue, time.Hour)
		}
		stop := start(t, queue)
		defer stop()

		time.Sleep(10 * time.Second)

		assert.Equal(t, 9, sender.count())
		assert.Equal(t, 2, sender.most)
	})
}

func TestAFullQueueAdmitsNothingUntilEmailsLeaveIt(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		queue := newQueue(t, &memoryStore{}, &scriptedSender{})
		for range 9 {
			enqueue(t, queue, time.Hour)
		}
		require.NoError(t, queue.Admit(t.Context()))
		enqueue(t, queue, time.Hour)
		require.ErrorIs(t, queue.Admit(t.Context()), mailqueue.ErrFull)

		stop := start(t, queue)
		defer stop()
		synctest.Wait()

		require.NoError(t, queue.Admit(t.Context()))
	})
}

func TestATransientFailureIsTriedAgainWithGrowingDelaysUntilTheServerIsBack(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		store, sender := &memoryStore{}, &scriptedSender{results: repeated(errTransient, 3)}
		queue := newQueue(t, store, sender)
		enqueue(t, queue, time.Hour)
		stop := start(t, queue)
		defer stop()

		time.Sleep(5 * time.Minute)

		assert.Equal(t, mailqueue.StatusSent, store.entry(0).status)
		require.Len(t, sender.attempts, 4)
		for index, delay := range []time.Duration{10 * time.Second, 30 * time.Second, time.Minute} {
			waited := sender.attempts[index+1].Sub(sender.attempts[index])
			assert.GreaterOrEqual(t, waited, delay)
			assert.LessOrEqual(t, waited, delay+5*time.Second)
		}
		assert.Equal(t, sender.messages[0].ID, sender.messages[3].ID)
	})
}

func TestAttemptsEndWhenTheEmailExpires(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		store, sender := &memoryStore{}, &scriptedSender{results: repeated(errTransient, 1000)}
		queue := newQueue(t, store, sender)
		enqueue(t, queue, time.Hour)
		stop := start(t, queue)
		defer stop()
		time.Sleep(62 * time.Minute)
		attempts := sender.count()

		time.Sleep(24 * time.Hour)

		assert.Equal(t, mailqueue.StatusExpired, store.entry(0).status)
		assert.Equal(t, attempts, sender.count())
	})
}

func TestARefusedEmailIsNotTriedAgain(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		store, sender := &memoryStore{}, &scriptedSender{results: repeated(errPermanent, 5)}
		queue := newQueue(t, store, sender)
		enqueue(t, queue, 24*time.Hour)
		stop := start(t, queue)
		defer stop()

		time.Sleep(time.Hour)

		assert.Equal(t, mailqueue.StatusFailed, store.entry(0).status)
		assert.Equal(t, 1, sender.count())
	})
}

func TestALostReplyIsTriedOnceMore(t *testing.T) {
	tests := []struct {
		name     string
		lost     int
		expected mailqueue.Status
	}{
		{name: "then accepted", lost: 1, expected: mailqueue.StatusSent},
		{name: "then lost again", lost: 5, expected: mailqueue.StatusUncertain},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				store, sender := &memoryStore{}, &scriptedSender{results: repeated(errUncertain, test.lost)}
				queue := newQueue(t, store, sender)
				enqueue(t, queue, 24*time.Hour)
				stop := start(t, queue)
				defer stop()

				time.Sleep(time.Hour)

				assert.Equal(t, test.expected, store.entry(0).status)
				assert.Equal(t, 2, sender.count())
			})
		})
	}
}

func TestAnObsoleteEmailIsNotTriedAgain(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		store, sender := &memoryStore{}, &scriptedSender{results: repeated(errTransient, 1)}
		queue := newQueue(t, store, sender)
		enqueue(t, queue, time.Hour)
		stop := start(t, queue)
		defer stop()
		synctest.Wait()

		store.makeObsolete(0)
		time.Sleep(2 * time.Minute)

		assert.Equal(t, mailqueue.StatusExpired, store.entry(0).status)
		assert.Equal(t, 1, sender.count())
	})
}

func TestStoppingLetsAShortAttemptFinishAndKeepsTheOthersForLater(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		store, sender := &memoryStore{}, &scriptedSender{duration: 2 * time.Second}
		queue := newQueue(t, store, sender)
		for range 3 {
			enqueue(t, queue, time.Hour)
		}
		stop := start(t, queue)
		synctest.Wait()

		stop()

		assert.Equal(t, mailqueue.StatusSent, store.entry(0).status)
		assert.Equal(t, mailqueue.StatusSent, store.entry(1).status)
		assert.Equal(t, mailqueue.StatusPending, store.entry(2).status)

		restarted := newQueue(t, store, sender)
		stopAgain := start(t, restarted)
		defer stopAgain()
		time.Sleep(3 * time.Second)
		assert.Equal(t, mailqueue.StatusSent, store.entry(2).status)
	})
}

func TestStoppingInterruptsASlowAttemptWhichIsDueAgainAtOnce(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		store, sender := &memoryStore{}, &scriptedSender{duration: 25 * time.Second}
		queue := newQueue(t, store, sender)
		enqueue(t, queue, time.Hour)
		stop := start(t, queue)
		synctest.Wait()
		started := time.Now()

		stop()

		assert.Equal(t, drain, time.Since(started))
		entry := store.entry(0)
		assert.Equal(t, mailqueue.StatusPending, entry.status)
		assert.Equal(t, "interrupted", entry.reason)
		assert.False(t, entry.next.After(time.Now()))
	})
}

func TestAnAttemptLostInACrashIsTakenAgainOnce(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		store, sender := &memoryStore{}, &scriptedSender{}
		queue := newQueue(t, store, sender)
		enqueue(t, queue, time.Hour)
		key, err := encryption.DeriveKey("secret", "test")
		require.NoError(t, err)
		// Another process claimed the email, then died without recording anything.
		_, found, err := store.ClaimEmail(t.Context(), key.ID(), time.Now(), time.Now().Add(2*time.Minute), 2)
		require.NoError(t, err)
		require.True(t, found)
		stop := start(t, queue)
		defer stop()

		time.Sleep(time.Minute)
		assert.Zero(t, sender.count())
		time.Sleep(2 * time.Minute)

		assert.Equal(t, mailqueue.StatusSent, store.entry(0).status)
		assert.Equal(t, 1, store.entry(0).uncertain)
	})
}

func TestAnEmailSealedWithAnotherKeyIsLeftToTheInstancesThatHoldIt(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		store, sender := &memoryStore{}, &scriptedSender{}
		enqueue(t, newQueue(t, store, sender), time.Hour)
		otherKey, err := encryption.DeriveKey("another secret", "test")
		require.NoError(t, err)
		queue := mailqueue.New(mailqueue.Settings{
			Store: store, Sender: sender, Key: otherKey, Concurrency: 1, Limit: 10, Now: time.Now, Random: rand.NewChaCha8([32]byte{2}),
		})
		stop := start(t, queue)
		defer stop()

		time.Sleep(time.Minute)

		assert.Equal(t, mailqueue.StatusPending, store.entry(0).status)
	})
}

func TestLogsWarnAboutABacklogAndNeverHoldTheRecipientOrTheCode(t *testing.T) {
	var logs bytes.Buffer
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, nil)))
	t.Cleanup(func() { slog.SetDefault(previous) })

	synctest.Test(t, func(t *testing.T) {
		results := append(repeated(errTransient, 6), errPermanent)
		queue := newQueue(t, &memoryStore{}, &scriptedSender{results: results})
		enqueue(t, queue, 24*time.Hour)
		stop := start(t, queue)
		defer stop()
		time.Sleep(2 * time.Hour)
	})

	assert.Contains(t, logs.String(), `msg="email not sent yet"`)
	assert.Contains(t, logs.String(), `msg="emails are waiting" count=1 limit=10`)
	assert.Contains(t, logs.String(), `kind=recovery attempt=7 reason="smtp_recipient: reply 550" status=failed`)
	assert.NotContains(t, logs.String(), "alice")
	assert.NotContains(t, logs.String(), "123456")
}

func TestStatusListsEveryStatusAndTheOldestWaitingEmail(t *testing.T) {
	now := time.Date(2026, time.December, 24, 10, 0, 0, 0, time.UTC)
	var output bytes.Buffer

	err := mailqueue.WriteStatus(&output, mailqueue.Statistics{
		Counts: map[mailqueue.Status]int64{mailqueue.StatusPending: 3, mailqueue.StatusSent: 12}, OldestWaiting: now.Add(-90 * time.Second),
	}, now)

	require.NoError(t, err)
	assert.Equal(t, "pending: 3\nsending: 0\nsent: 12\nfailed: 0\nuncertain: 0\nexpired: 0\noldest waiting: 1m30s\n", output.String())
}

type brokenStore struct{ mailqueue.Store }

func (brokenStore) CountWaitingEmails(context.Context, int) (int, error) {
	return 0, errors.New("no database")
}

func TestAdmitDoesNotMistakeADatabaseFailureForAFullQueue(t *testing.T) {
	err := newQueue(t, brokenStore{}, nil).Admit(t.Context())

	require.Error(t, err)
	assert.NotErrorIs(t, err, mailqueue.ErrFull)
}
