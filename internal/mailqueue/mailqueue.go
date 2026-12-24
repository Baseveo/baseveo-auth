// Package mailqueue keeps the emails to send in the database and delivers them with a bounded
// number of connections. An accepted email survives a restart, is tried again while the mail
// server is unavailable, and is dropped once its link is used, replaced or expired.
//
// Delivery is at least once: when the server's last reply is lost, nobody can tell whether it
// took the email, and the queue tries once more under the same Message-ID.
package mailqueue

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"sync"
	"time"

	"github.com/baseveo/baseveo-auth/internal/mail"
)

// ErrFull refuses new emails while too many are waiting.
var ErrFull = errors.New("too many emails are waiting to be sent")

const (
	// pollInterval is how long an idle queue waits before it looks for due retries, and for
	// emails that another instance accepted. An email accepted here wakes it at once.
	pollInterval = 5 * time.Second
	// MaintenanceInterval separates two runs of Maintain.
	MaintenanceInterval = time.Minute
	// attemptTimeout bounds one attempt, from the connection to the last reply.
	attemptTimeout = 30 * time.Second
	// leaseDuration is after how long an attempt without a recorded outcome counts as lost. It
	// leaves a finished attempt ample time to record its outcome.
	leaseDuration = 4 * attemptTimeout
	// recordTimeout bounds the recording of an outcome, which goes on during a shutdown.
	recordTimeout = 3 * time.Second
	// maximumUncertainAttempts is how many attempts may end without a known outcome before the
	// queue gives up: more would risk many copies of the same email.
	maximumUncertainAttempts = 2
	// backlogAge is how long the oldest email waits before Maintain warns.
	backlogAge = 5 * time.Minute
)

// retryDelays separate the attempts; the last one repeats until the email expires.
var retryDelays = []time.Duration{10 * time.Second, 30 * time.Second, time.Minute, 2 * time.Minute, 5 * time.Minute, 15 * time.Minute, 30 * time.Minute}

// Status is where a delivery stands.
type Status string

// The statuses of a delivery. All but the first two are final.
const (
	StatusPending Status = "pending"
	StatusSending Status = "sending"
	// StatusSent: the mail server took the email.
	StatusSent Status = "sent"
	// StatusFailed: the mail server refused the email for good.
	StatusFailed Status = "failed"
	// StatusUncertain: the outcome of the last attempts is unknown; the email may have arrived.
	StatusUncertain Status = "uncertain"
	// StatusExpired: the email's link was used or expired before the email could be sent.
	StatusExpired Status = "expired"
)

// Reasons the queue gives by itself, next to those of mail.DeliveryError.
const (
	reasonUnreadable  = "unreadable_content"
	reasonInterrupted = "interrupted"
)

// Email is an email to deliver.
type Email struct {
	// UserID is the account the email is about: deleting it drops the email.
	UserID string
	// TokenHash names the one-time token the email carries, empty for a notice. The email is
	// only sent while that token still works.
	TokenHash []byte
	// Kind is the template's name; logs name an email by it.
	Kind string
	// ExpiresAt is when the email is no longer worth sending.
	ExpiresAt time.Time
	Message   mail.Message
}

// Entry is an email as the store keeps it, with its content sealed.
type Entry struct {
	ID        string
	UserID    string
	TokenHash []byte
	Kind      string
	KeyID     string
	Content   []byte
	CreatedAt time.Time
	ExpiresAt time.Time
}

// Claim is an entry taken for one attempt.
type Claim struct {
	ID      string
	Kind    string
	Content []byte
	// Attempt counts from 1. Only the latest attempt can record an outcome.
	Attempt int
	// UncertainAttempts is how many earlier attempts ended without a known outcome.
	UncertainAttempts int
}

// Outcome is what an attempt ends with.
type Outcome struct {
	Status Status
	Reason string
	// NextAttemptAt is set with StatusPending.
	NextAttemptAt time.Time
	// Uncertain counts the attempt among those without a known outcome.
	Uncertain bool
}

// Settled counts the deliveries that ended without a new attempt.
type Settled struct {
	Expired   int64
	Uncertain int64
}

// Statistics describe the queue.
type Statistics struct {
	// Counts gives the number of deliveries by status, over the last day for the final ones.
	Counts map[Status]int64
	// OldestWaiting is when the oldest unfinished email was accepted; zero without any.
	OldestWaiting time.Time
}

// Waiting is the number of unfinished deliveries.
func (statistics Statistics) Waiting() int64 {
	return statistics.Counts[StatusPending] + statistics.Counts[StatusSending]
}

// Store keeps the deliveries.
type Store interface {
	// CountWaitingEmails counts the unfinished deliveries, stopping at atMost.
	CountWaitingEmails(ctx context.Context, atMost int) (int, error)
	// AddEmail stores entry, due at once. It stores nothing and returns nil when the user or the
	// token is gone: the email is already obsolete.
	AddEmail(ctx context.Context, entry Entry) error
	// ClaimEmail takes the due delivery that has waited longest, among those sealed with keyID
	// whose link still works, and returns false without any. An attempt whose lease ended is
	// taken again, and counted as uncertain, unless maximumUncertain is reached.
	ClaimEmail(ctx context.Context, keyID string, now, leaseUntil time.Time, maximumUncertain int) (Claim, bool, error)
	// RecordEmail records the outcome of an attempt, and erases the content with a final one. It
	// does nothing when the attempt is no longer the latest one.
	RecordEmail(ctx context.Context, id string, attempt int, outcome Outcome, now time.Time) error
	// SettleEmails ends the deliveries that will not be tried again: expired ones, those whose
	// link was used, and those whose last allowed attempt was lost.
	SettleEmails(ctx context.Context, now time.Time, maximumUncertain int) (Settled, error)
	EmailStatistics(ctx context.Context) (Statistics, error)
}

// Sender makes one attempt; mail.SMTPSender is one.
type Sender interface {
	Send(ctx context.Context, message mail.Message) error
}

// Key seals the content of the emails; encryption.Key is one.
type Key interface {
	ID() string
	Seal(random io.Reader, plaintext, associatedData []byte) ([]byte, error)
	Open(sealed, associatedData []byte) ([]byte, error)
}

// Settings are what a Queue works with.
type Settings struct {
	Store  Store
	Sender Sender
	Key    Key
	// Concurrency is the most attempts this instance makes at once.
	Concurrency int
	// Limit is how many emails may wait before Admit refuses more. It is checked before a request
	// does anything, so concurrent requests can go slightly beyond it.
	Limit int
	// Now and Random are time.Now and crypto/rand.Reader in production.
	Now    func() time.Time
	Random io.Reader
}

// Queue accepts emails and delivers them.
type Queue struct {
	settings Settings
	wake     chan struct{}
}

// New returns a queue; Run delivers its emails.
func New(settings Settings) *Queue {
	return &Queue{settings: settings, wake: make(chan struct{}, 1)}
}

// Admit returns ErrFull while too many emails are waiting. A request that may send an email
// calls it before looking anything up, so that a refusal does not depend on the account.
func (queue *Queue) Admit(ctx context.Context) error {
	waiting, err := queue.settings.Store.CountWaitingEmails(ctx, queue.settings.Limit)
	if err != nil {
		return fmt.Errorf("count waiting emails: %w", err)
	}
	if waiting >= queue.settings.Limit {
		return ErrFull
	}
	return nil
}

// Enqueue stores the email: once it returns nil, the email survives a restart.
func (queue *Queue) Enqueue(ctx context.Context, email Email) error {
	identifier := make([]byte, 16)
	if _, err := io.ReadFull(queue.settings.Random, identifier); err != nil {
		return fmt.Errorf("draw email ID: %w", err)
	}
	id := hex.EncodeToString(identifier)
	content, err := json.Marshal(email.Message)
	if err != nil {
		return fmt.Errorf("encode email: %w", err)
	}
	sealed, err := queue.settings.Key.Seal(queue.settings.Random, content, []byte(id))
	if err != nil {
		return fmt.Errorf("seal email: %w", err)
	}
	err = queue.settings.Store.AddEmail(ctx, Entry{
		ID: id, UserID: email.UserID, TokenHash: email.TokenHash, Kind: email.Kind,
		KeyID: queue.settings.Key.ID(), Content: sealed,
		CreatedAt: queue.settings.Now(), ExpiresAt: email.ExpiresAt,
	})
	if err != nil {
		return fmt.Errorf("store email: %w", err)
	}
	select {
	case queue.wake <- struct{}{}:
	default:
		// Already awake.
	}
	return nil
}

// Run delivers emails until ctx ends. It then starts no attempt, lets those in progress finish
// for at most drain, interrupts the others, and returns once every outcome is recorded. Emails
// still waiting go out when a service starts again.
func (queue *Queue) Run(ctx context.Context, drain time.Duration) {
	sendContext, interrupt := context.WithCancel(context.WithoutCancel(ctx))
	defer interrupt()
	stopDrain := context.AfterFunc(ctx, func() {
		timer := time.NewTimer(drain)
		defer timer.Stop()
		select {
		case <-timer.C:
			interrupt()
		case <-sendContext.Done():
		}
	})
	defer stopDrain()

	var running sync.WaitGroup
	defer running.Wait()
	running.Go(func() { queue.maintainEvery(ctx, MaintenanceInterval) })

	slots := make(chan struct{}, queue.settings.Concurrency)
	for {
		select {
		case <-ctx.Done():
			return
		case slots <- struct{}{}:
		}
		claim, found := queue.claim(ctx)
		if !found {
			<-slots
			if !queue.waitForWork(ctx) {
				return
			}
			continue
		}
		running.Go(func() {
			defer func() { <-slots }()
			queue.attempt(sendContext, claim)
		})
	}
}

// waitForWork returns false once ctx has ended.
func (queue *Queue) waitForWork(ctx context.Context) bool {
	timer := time.NewTimer(pollInterval)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-queue.wake:
	case <-timer.C:
	}
	return true
}

func (queue *Queue) claim(ctx context.Context) (Claim, bool) {
	if ctx.Err() != nil {
		return Claim{}, false
	}
	now := queue.settings.Now()
	claim, found, err := queue.settings.Store.ClaimEmail(ctx, queue.settings.Key.ID(), now, now.Add(leaseDuration), maximumUncertainAttempts)
	if err != nil {
		if ctx.Err() == nil {
			slog.ErrorContext(ctx, "cannot read the emails to send", "error", err)
		}
		return Claim{}, false
	}
	return claim, found
}

// attempt sends one email and records the outcome.
func (queue *Queue) attempt(ctx context.Context, claim Claim) {
	outcome := queue.send(ctx, claim)

	attributes := []any{"delivery", claim.ID, "kind", claim.Kind, "attempt", claim.Attempt, "reason", outcome.Reason}
	switch outcome.Status {
	case StatusSent:
	case StatusPending:
		slog.WarnContext(ctx, "email not sent yet", append(attributes, "next_attempt_at", outcome.NextAttemptAt)...)
	default:
		slog.ErrorContext(ctx, "email not sent", append(attributes, "status", string(outcome.Status))...)
	}

	recordContext, cancel := context.WithTimeout(context.WithoutCancel(ctx), recordTimeout)
	defer cancel()
	if err := queue.settings.Store.RecordEmail(recordContext, claim.ID, claim.Attempt, outcome, queue.settings.Now()); err != nil {
		// The attempt then counts as lost once its lease ends.
		slog.ErrorContext(ctx, "cannot record the outcome of an email", "delivery", claim.ID, "status", string(outcome.Status), "error", err)
	}
}

func (queue *Queue) send(ctx context.Context, claim Claim) Outcome {
	message, err := queue.open(claim)
	if err != nil {
		return Outcome{Status: StatusFailed, Reason: reasonUnreadable}
	}
	sendContext, cancel := context.WithTimeout(ctx, attemptTimeout)
	defer cancel()
	err = queue.settings.Sender.Send(sendContext, message)
	if err == nil {
		return Outcome{Status: StatusSent}
	}

	now := queue.settings.Now()
	retry := Outcome{Status: StatusPending, Reason: err.Error(), NextAttemptAt: now.Add(retryDelay(claim.Attempt))}
	var deliveryError *mail.DeliveryError
	switch {
	case errors.As(err, &deliveryError) && deliveryError.Result == mail.ResultUncertain:
		retry.Uncertain = true
		if claim.UncertainAttempts+1 >= maximumUncertainAttempts {
			retry.Status, retry.NextAttemptAt = StatusUncertain, time.Time{}
		}
	case errors.As(err, &deliveryError) && deliveryError.Result == mail.ResultPermanent:
		retry.Status, retry.NextAttemptAt = StatusFailed, time.Time{}
	case ctx.Err() != nil:
		// The shutdown interrupted it, not the mail server: it is due as soon as a service starts.
		retry.Reason, retry.NextAttemptAt = reasonInterrupted, now
	}
	return retry
}

func (queue *Queue) open(claim Claim) (mail.Message, error) {
	content, err := queue.settings.Key.Open(claim.Content, []byte(claim.ID))
	if err != nil {
		return mail.Message{}, err
	}
	var message mail.Message
	if err := json.Unmarshal(content, &message); err != nil {
		return mail.Message{}, err
	}
	// The same on every attempt, so that mail servers and clients can recognize a second copy.
	message.ID = claim.ID
	return message, nil
}

// retryDelay is how long to wait after the given attempt, counted from 1.
func retryDelay(attempt int) time.Duration {
	return retryDelays[min(max(attempt, 1), len(retryDelays))-1]
}

func (queue *Queue) maintainEvery(ctx context.Context, interval time.Duration) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		queue.Maintain(ctx)
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

// Maintain ends the deliveries that will not be tried again, and warns when emails wait for too
// long or are close to the limit.
func (queue *Queue) Maintain(ctx context.Context) {
	now := queue.settings.Now()
	settled, err := queue.settings.Store.SettleEmails(ctx, now, maximumUncertainAttempts)
	if err != nil {
		if ctx.Err() == nil {
			slog.ErrorContext(ctx, "cannot end obsolete emails", "error", err)
		}
		return
	}
	if settled != (Settled{}) {
		slog.WarnContext(ctx, "emails ended without being sent", "expired", settled.Expired, "uncertain", settled.Uncertain)
	}
	statistics, err := queue.settings.Store.EmailStatistics(ctx)
	if err != nil {
		if ctx.Err() == nil {
			slog.ErrorContext(ctx, "cannot count the emails to send", "error", err)
		}
		return
	}
	waiting := statistics.Waiting()
	if waiting == 0 {
		return
	}
	age := now.Sub(statistics.OldestWaiting)
	if age >= backlogAge || waiting*5 >= int64(queue.settings.Limit)*4 {
		slog.WarnContext(ctx, "emails are waiting", "count", waiting, "limit", queue.settings.Limit, "oldest_age", age.Round(time.Second))
	}
}
