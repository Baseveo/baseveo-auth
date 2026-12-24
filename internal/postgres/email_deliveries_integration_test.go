//go:build integration

package postgres_test

import (
	"bufio"
	"context"
	"crypto/rand"
	"net"
	netmail "net/mail"
	"net/textproto"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/baseveo/baseveo-auth/internal/account"
	"github.com/baseveo/baseveo-auth/internal/cleanup"
	"github.com/baseveo/baseveo-auth/internal/encryption"
	"github.com/baseveo/baseveo-auth/internal/mail"
	"github.com/baseveo/baseveo-auth/internal/mailqueue"
	"github.com/baseveo/baseveo-auth/internal/postgres"
)

const (
	testKeyID            = "key"
	maximumTestUncertain = 2
)

// saveLink stores a link of the user and returns its hash.
func saveLink(t *testing.T, store *postgres.Store, userID, token string, createdAt time.Time) []byte {
	t.Helper()
	hash := []byte("hash of " + token)
	require.NoError(t, store.SaveOneTimeToken(t.Context(), account.NewOneTimeToken{
		Hash: hash, CodeHash: []byte("code"), UserID: userID, Purpose: account.PurposePasswordRecovery,
		CreatedAt: createdAt, ExpiresAt: createdAt.Add(time.Hour),
	}, createdAt))
	return hash
}

func emailEntry(id, userID string, tokenHash []byte) mailqueue.Entry {
	return mailqueue.Entry{
		ID: id, UserID: userID, TokenHash: tokenHash, Kind: "recovery", KeyID: testKeyID,
		Content: []byte("sealed"), CreatedAt: now, ExpiresAt: now.Add(time.Hour),
	}
}

func claimEmail(t *testing.T, store *postgres.Store, at time.Time) (mailqueue.Claim, bool) {
	t.Helper()
	claim, found, err := store.ClaimEmail(t.Context(), testKeyID, at, at.Add(time.Minute), maximumTestUncertain)
	require.NoError(t, err)
	return claim, found
}

// emailRow is what the database keeps of a delivery.
type emailRow struct {
	status  string
	reason  *string
	content []byte
}

func readEmail(t *testing.T, pool *pgxpool.Pool, id string) emailRow {
	t.Helper()
	var row emailRow
	err := pool.QueryRow(t.Context(), "SELECT status, reason, content FROM auth.email_deliveries WHERE id = $1", id).Scan(&row.status, &row.reason, &row.content)
	require.NoError(t, err)
	return row
}

// readOnlyEmail reads the only delivery.
func readOnlyEmail(t *testing.T, pool *pgxpool.Pool) emailRow {
	t.Helper()
	var id string
	require.NoError(t, pool.QueryRow(t.Context(), "SELECT id FROM auth.email_deliveries").Scan(&id))
	return readEmail(t, pool, id)
}

func countEmails(t *testing.T, pool *pgxpool.Pool) int {
	t.Helper()
	var count int
	require.NoError(t, pool.QueryRow(t.Context(), "SELECT count(*) FROM auth.email_deliveries").Scan(&count))
	return count
}

func TestAnEmailIsClaimedOnceAndItsContentErasedWithTheOutcome(t *testing.T) {
	store, pool := newStoreAndPool(t)
	user, _ := createUserWithSession(t, store)
	require.NoError(t, store.AddEmail(t.Context(), emailEntry("a", user.ID, saveLink(t, store, user.ID, "link", now))))

	claim, found := claimEmail(t, store, now)
	_, foundAgain := claimEmail(t, store, now)
	recordErr := store.RecordEmail(t.Context(), "a", 1, mailqueue.Outcome{Status: mailqueue.StatusSent}, now)

	require.True(t, found)
	assert.Equal(t, mailqueue.Claim{ID: "a", Kind: "recovery", Content: []byte("sealed"), Attempt: 1}, claim)
	assert.False(t, foundAgain)
	require.NoError(t, recordErr)
	assert.Equal(t, emailRow{status: "sent"}, readEmail(t, pool, "a"))
}

func TestObsoleteEmailsAreNeverClaimed(t *testing.T) {
	tests := []struct {
		name string
		end  func(t *testing.T, store *postgres.Store, userID string, hash []byte)
		at   time.Time
		// deleted emails leave no row; the others end as expired.
		deleted bool
	}{
		{name: "used link", at: now, end: func(t *testing.T, store *postgres.Store, _ string, hash []byte) {
			t.Helper()
			_, err := store.UseOneTimeToken(t.Context(), hash, account.PurposePasswordRecovery, now)
			require.NoError(t, err)
		}},
		{name: "expired link", at: now.Add(time.Hour), end: func(*testing.T, *postgres.Store, string, []byte) {}},
		{name: "replaced link", at: now, deleted: true, end: func(t *testing.T, store *postgres.Store, userID string, _ []byte) {
			t.Helper()
			saveLink(t, store, userID, "newer link", now)
		}},
		{name: "cancelled link", at: now, deleted: true, end: func(t *testing.T, store *postgres.Store, userID string, _ []byte) {
			t.Helper()
			require.NoError(t, store.DeleteOneTimeTokens(t.Context(), userID, account.PurposePasswordRecovery))
		}},
		{name: "deleted user", at: now, deleted: true, end: func(t *testing.T, store *postgres.Store, userID string, _ []byte) {
			t.Helper()
			require.NoError(t, store.DeleteUser(t.Context(), userID))
		}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			store, pool := newStoreAndPool(t)
			user, _ := createUserWithSession(t, store)
			hash := saveLink(t, store, user.ID, "link", now)
			require.NoError(t, store.AddEmail(t.Context(), emailEntry("a", user.ID, hash)))

			test.end(t, store, user.ID, hash)

			_, found := claimEmail(t, store, test.at)
			assert.False(t, found)
			settled, err := store.SettleEmails(t.Context(), test.at, maximumTestUncertain)
			require.NoError(t, err)
			if test.deleted {
				assert.Zero(t, settled)
				assert.Zero(t, countEmails(t, pool))
				return
			}
			assert.Equal(t, mailqueue.Settled{Expired: 1}, settled)
			assert.Equal(t, emailRow{status: "expired"}, readEmail(t, pool, "a"))
		})
	}
}

func TestAnEmailWhoseLinkWasReplacedMeanwhileIsNotStored(t *testing.T) {
	store, pool := newStoreAndPool(t)
	user, _ := createUserWithSession(t, store)

	err := store.AddEmail(t.Context(), emailEntry("a", user.ID, []byte("no such link")))

	require.NoError(t, err)
	assert.Zero(t, countEmails(t, pool))
}

func TestANoticeNeedsNoLink(t *testing.T) {
	store, _ := newStoreAndPool(t)
	user, _ := createUserWithSession(t, store)
	require.NoError(t, store.AddEmail(t.Context(), emailEntry("a", user.ID, nil)))

	_, found := claimEmail(t, store, now)

	assert.True(t, found)
}

func TestARetryWaitsForItsTimeAndALateOutcomeIsIgnored(t *testing.T) {
	store, pool := newStoreAndPool(t)
	user, _ := createUserWithSession(t, store)
	require.NoError(t, store.AddEmail(t.Context(), emailEntry("a", user.ID, nil)))
	claimEmail(t, store, now)
	require.NoError(t, store.RecordEmail(t.Context(), "a", 1, mailqueue.Outcome{
		Status: mailqueue.StatusPending, Reason: "smtp_recipient: reply 450", NextAttemptAt: now.Add(10 * time.Second),
	}, now))

	_, tooEarly := claimEmail(t, store, now.Add(9*time.Second))
	second, found := claimEmail(t, store, now.Add(10*time.Second))
	lateErr := store.RecordEmail(t.Context(), "a", 1, mailqueue.Outcome{Status: mailqueue.StatusFailed}, now)

	assert.False(t, tooEarly)
	require.True(t, found)
	assert.Equal(t, 2, second.Attempt)
	assert.Zero(t, second.UncertainAttempts)
	require.NoError(t, lateErr)
	assert.Equal(t, "sending", readEmail(t, pool, "a").status)
}

func TestALostAttemptIsTakenAgainOnceThenEndsAsUncertain(t *testing.T) {
	store, pool := newStoreAndPool(t)
	user, _ := createUserWithSession(t, store)
	require.NoError(t, store.AddEmail(t.Context(), emailEntry("a", user.ID, nil)))
	claimEmail(t, store, now)

	second, found := claimEmail(t, store, now.Add(time.Minute))
	_, foundThird := claimEmail(t, store, now.Add(2*time.Minute))
	settled, err := store.SettleEmails(t.Context(), now.Add(2*time.Minute), maximumTestUncertain)

	require.True(t, found)
	assert.Equal(t, 1, second.UncertainAttempts)
	assert.False(t, foundThird)
	require.NoError(t, err)
	assert.Equal(t, mailqueue.Settled{Uncertain: 1}, settled)
	assert.Equal(t, emailRow{status: "uncertain"}, readEmail(t, pool, "a"))
}

func TestCountingWaitingEmailsStopsAtTheLimitAndIgnoresFinishedOnes(t *testing.T) {
	store, _ := newStoreAndPool(t)
	user, _ := createUserWithSession(t, store)
	for _, id := range []string{"a", "b", "c"} {
		require.NoError(t, store.AddEmail(t.Context(), emailEntry(id, user.ID, nil)))
	}
	claim, _ := claimEmail(t, store, now)
	require.NoError(t, store.RecordEmail(t.Context(), claim.ID, 1, mailqueue.Outcome{Status: mailqueue.StatusSent}, now))

	all, allErr := store.CountWaitingEmails(t.Context(), 10)
	capped, cappedErr := store.CountWaitingEmails(t.Context(), 1)
	statistics, statisticsErr := store.EmailStatistics(t.Context())

	require.NoError(t, allErr)
	require.NoError(t, cappedErr)
	require.NoError(t, statisticsErr)
	assert.Equal(t, 2, all)
	assert.Equal(t, 1, capped)
	assert.Equal(t, map[mailqueue.Status]int64{mailqueue.StatusPending: 2, mailqueue.StatusSent: 1}, statistics.Counts)
	assert.True(t, now.Equal(statistics.OldestWaiting))
}

func TestCleanDeletesFinishedAndAbandonedEmailsAfterTheGracePeriod(t *testing.T) {
	store, pool := newStoreAndPool(t)
	user, _ := createUserWithSession(t, store)
	require.NoError(t, store.AddEmail(t.Context(), emailEntry("finished", user.ID, nil)))
	claimEmail(t, store, now)
	require.NoError(t, store.RecordEmail(t.Context(), "finished", 1, mailqueue.Outcome{Status: mailqueue.StatusSent}, now))
	// As left by a service restarted without SMTP_HOST.
	require.NoError(t, store.AddEmail(t.Context(), emailEntry("abandoned", user.ID, nil)))
	recent := emailEntry("recent", user.ID, nil)
	recent.ExpiresAt = now.Add(48 * time.Hour)
	require.NoError(t, store.AddEmail(t.Context(), recent))

	result, err := store.Clean(t.Context(), cleanup.Cleaner{}.Policy(now.Add(26*time.Hour)))

	require.NoError(t, err)
	assert.Equal(t, int64(2), result.EmailDeliveries)
	assert.Equal(t, 1, countEmails(t, pool))
}

// smtpServer is an SMTP server on the loopback interface. It counts its simultaneous sessions
// and keeps the recipients of the emails it took.
type smtpServer struct {
	listener net.Listener
	sessions sync.WaitGroup

	mutex sync.Mutex
	// delay is how long the server takes to accept an email.
	delay time.Duration
	// loseReplies is how many accepted emails get no reply: the server hangs up instead.
	loseReplies int
	open, most  int
	recipients  []string
}

func startSMTPServer(t *testing.T, address string) *smtpServer {
	t.Helper()
	var listenConfig net.ListenConfig
	listener, err := listenConfig.Listen(t.Context(), "tcp", address)
	require.NoError(t, err)
	server := &smtpServer{listener: listener}
	server.sessions.Go(func() {
		for {
			connection, err := listener.Accept()
			if err != nil {
				return
			}
			server.sessions.Go(func() { server.serve(connection) })
		}
	})
	t.Cleanup(func() {
		assert.NoError(t, listener.Close())
		server.sessions.Wait()
	})
	return server
}

// serve answers one session. A client that hangs up ends it.
func (server *smtpServer) serve(connection net.Conn) {
	defer connection.Close() //nolint:errcheck // The client may have hung up first.
	server.mutex.Lock()
	server.open++
	server.most = max(server.most, server.open)
	server.mutex.Unlock()
	defer func() {
		server.mutex.Lock()
		defer server.mutex.Unlock()
		server.open--
	}()

	reader := textproto.NewReader(bufio.NewReader(connection))
	writer := textproto.NewWriter(bufio.NewWriter(connection))
	reply := func(line string) bool { return writer.PrintfLine("%s", line) == nil }
	if !reply("220 test ESMTP") {
		return
	}
	recipient := ""
	for {
		line, err := reader.ReadLine()
		if err != nil {
			return
		}
		switch strings.ToUpper(strings.SplitN(line, " ", 2)[0]) {
		case "RCPT":
			recipient = strings.Trim(strings.TrimPrefix(line, "RCPT TO:"), "<>")
			if !reply("250 ok") {
				return
			}
		case "DATA":
			if !reply("354 go ahead") {
				return
			}
			if _, err := reader.ReadDotLines(); err != nil {
				return
			}
			if !server.accept(recipient) || !reply("250 queued") {
				return
			}
		case "QUIT":
			reply("221 bye")
			return
		default:
			if !reply("250 ok") {
				return
			}
		}
	}
}

// accept takes an email and returns whether to reply.
func (server *smtpServer) accept(recipient string) bool {
	server.mutex.Lock()
	server.recipients = append(server.recipients, recipient)
	delay, lost := server.delay, server.loseReplies > 0
	if lost {
		server.loseReplies--
	}
	server.mutex.Unlock()
	time.Sleep(delay)
	return !lost
}

func (server *smtpServer) taken() []string {
	server.mutex.Lock()
	defer server.mutex.Unlock()
	return append([]string(nil), server.recipients...)
}

// queueClock is time.Now plus what the test skipped.
type queueClock struct {
	mutex   sync.Mutex
	skipped time.Duration
}

func (clock *queueClock) Now() time.Time {
	clock.mutex.Lock()
	defer clock.mutex.Unlock()
	return time.Now().Add(clock.skipped)
}

func (clock *queueClock) Skip(duration time.Duration) {
	clock.mutex.Lock()
	defer clock.mutex.Unlock()
	clock.skipped += duration
}

func newSMTPQueue(t *testing.T, store *postgres.Store, address string, clock *queueClock) *mailqueue.Queue {
	t.Helper()
	host, port, err := net.SplitHostPort(address)
	require.NoError(t, err)
	key, err := encryption.DeriveKey("secret", "test")
	require.NoError(t, err)
	settings := mail.SMTPSettings{Host: host, Port: port, Sender: &netmail.Address{Address: "no-reply@example.com"}}
	return mailqueue.New(mailqueue.Settings{
		Store: store, Sender: mail.NewSMTPSender(settings, clock.Now, rand.Reader), Key: key,
		Concurrency: 3, Limit: 100, Now: clock.Now, Random: rand.Reader,
	})
}

func runQueue(t *testing.T, queue *mailqueue.Queue) (stop func()) {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() {
		defer close(done)
		queue.Run(ctx, 200*time.Millisecond)
	}()
	return func() {
		cancel()
		<-done
	}
}

func enqueueNotice(t *testing.T, queue *mailqueue.Queue, clock *queueClock, userID, recipient string) {
	t.Helper()
	require.NoError(t, queue.Enqueue(t.Context(), mailqueue.Email{
		UserID: userID, Kind: "notice", ExpiresAt: clock.Now().Add(24 * time.Hour),
		Message: mail.Message{To: recipient, Subject: "Notice", Body: "body"},
	}))
}

func emailCount(t *testing.T, store *postgres.Store, status mailqueue.Status) int64 {
	t.Helper()
	statistics, err := store.EmailStatistics(t.Context())
	require.NoError(t, err)
	return statistics.Counts[status]
}

func TestABurstOfEmailsOpensAtMostTheConfiguredConnectionsAndSendsEachOnce(t *testing.T) {
	store, _ := newStoreAndPool(t)
	user, _ := createUserWithSession(t, store)
	server := startSMTPServer(t, "127.0.0.1:0")
	server.delay = 10 * time.Millisecond
	clock := &queueClock{}
	address := server.listener.Addr().String()
	// Two instances share the database.
	first, second := newSMTPQueue(t, store, address, clock), newSMTPQueue(t, store, address, clock)
	for range 60 {
		enqueueNotice(t, first, clock, user.ID, rand.Text()+"@example.com")
	}

	stopFirst, stopSecond := runQueue(t, first), runQueue(t, second)
	defer stopFirst()
	defer stopSecond()

	require.Eventually(t, func() bool { return emailCount(t, store, mailqueue.StatusSent) == 60 }, 10*time.Second, 20*time.Millisecond)
	recipients := map[string]bool{}
	for _, recipient := range server.taken() {
		recipients[recipient] = true
	}
	assert.Len(t, server.taken(), 60)
	assert.Len(t, recipients, 60)
	assert.LessOrEqual(t, server.most, 6)
}

func TestEmailsAcceptedDuringAnOutageGoOutAfterARestart(t *testing.T) {
	store, pool := newStoreAndPool(t)
	user, _ := createUserWithSession(t, store)
	server := startSMTPServer(t, "127.0.0.1:0")
	address := server.listener.Addr().String()
	clock := &queueClock{}
	// Nothing listens on port 1: connections are refused.
	outage := newSMTPQueue(t, store, "127.0.0.1:1", clock)
	enqueueNotice(t, outage, clock, user.ID, "alice@example.com")
	stop := runQueue(t, outage)
	require.Eventually(t, func() bool {
		row := readOnlyEmail(t, pool)
		return row.status == "pending" && row.reason != nil
	}, 5*time.Second, 10*time.Millisecond)
	stop()

	clock.Skip(time.Minute)
	stopRestarted := runQueue(t, newSMTPQueue(t, store, address, clock))
	defer stopRestarted()

	require.Eventually(t, func() bool { return emailCount(t, store, mailqueue.StatusSent) == 1 }, 5*time.Second, 10*time.Millisecond)
	assert.Equal(t, []string{"alice@example.com"}, server.taken())
}

func TestALostReplyIsRecordedAsUncertainAndTriedOnceMore(t *testing.T) {
	store, _ := newStoreAndPool(t)
	user, _ := createUserWithSession(t, store)
	server := startSMTPServer(t, "127.0.0.1:0")
	server.loseReplies = 10
	clock := &queueClock{}
	address := server.listener.Addr().String()
	queue := newSMTPQueue(t, store, address, clock)
	enqueueNotice(t, queue, clock, user.ID, "alice@example.com")
	stop := runQueue(t, queue)
	require.Eventually(t, func() bool { return emailCount(t, store, mailqueue.StatusPending) == 1 && len(server.taken()) == 1 }, 5*time.Second, 10*time.Millisecond)
	stop()

	clock.Skip(time.Hour)
	stop = runQueue(t, newSMTPQueue(t, store, address, clock))
	defer stop()

	require.Eventually(t, func() bool { return emailCount(t, store, mailqueue.StatusUncertain) == 1 }, 5*time.Second, 10*time.Millisecond)
	assert.Len(t, server.taken(), 2)
}

func TestStoppingDuringASlowDeliveryReturnsInTimeAndRecordsItsOutcome(t *testing.T) {
	store, _ := newStoreAndPool(t)
	user, _ := createUserWithSession(t, store)
	server := startSMTPServer(t, "127.0.0.1:0")
	server.delay = 2 * time.Second
	clock := &queueClock{}
	queue := newSMTPQueue(t, store, server.listener.Addr().String(), clock)
	enqueueNotice(t, queue, clock, user.ID, "alice@example.com")
	stop := runQueue(t, queue)
	require.Eventually(t, func() bool { return len(server.taken()) == 1 }, 5*time.Second, 5*time.Millisecond)
	started := time.Now()

	stop()

	assert.Less(t, time.Since(started), time.Second)
	// The content was handed over but not accepted: the outcome is unknown, and tried once more.
	claim, found, err := store.ClaimEmail(t.Context(), queueKeyID(t), clock.Now().Add(time.Minute), clock.Now().Add(2*time.Minute), maximumTestUncertain)
	require.NoError(t, err)
	require.True(t, found)
	assert.Equal(t, 1, claim.UncertainAttempts)
}

func queueKeyID(t *testing.T) string {
	t.Helper()
	key, err := encryption.DeriveKey("secret", "test")
	require.NoError(t, err)
	return key.ID()
}
