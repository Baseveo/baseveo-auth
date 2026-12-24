package postgres

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/baseveo/baseveo-auth/internal/mailqueue"
)

// linkStillWorks holds for a delivery without a link, or whose link can still be used at $1.
const linkStillWorks = `(delivery.token_hash IS NULL OR EXISTS (
	SELECT FROM auth.one_time_tokens AS token
	WHERE token.token_hash = delivery.token_hash AND token.used_at IS NULL AND token.expires_at > $1
))`

// CountWaitingEmails implements mailqueue.Store.
func (store *Store) CountWaitingEmails(ctx context.Context, atMost int) (int, error) {
	var count int
	err := store.pool.QueryRow(ctx, `
		SELECT count(*) FROM (
			SELECT FROM auth.email_deliveries WHERE finished_at IS NULL LIMIT $1
		) AS waiting`,
		atMost,
	).Scan(&count)
	if err != nil {
		return 0, fmt.Errorf("count waiting emails: %w", err)
	}
	return count, nil
}

// AddEmail implements mailqueue.Store.
func (store *Store) AddEmail(ctx context.Context, entry mailqueue.Entry) error {
	_, err := store.pool.Exec(ctx, `
		INSERT INTO auth.email_deliveries (id, user_id, token_hash, kind, key_id, content, next_attempt_at, created_at, expires_at)
		VALUES ($1, $2::uuid, $3, $4, $5, $6, $7, $7, $8)`,
		entry.ID, entry.UserID, entry.TokenHash, entry.Kind, entry.KeyID, entry.Content, entry.CreatedAt, entry.ExpiresAt,
	)
	if isForeignKeyViolation(err) {
		// A concurrent request replaced the link, or deleted the user.
		return nil
	}
	if err != nil {
		return fmt.Errorf("insert email delivery: %w", err)
	}
	return nil
}

// ClaimEmail implements mailqueue.Store. SKIP LOCKED lets several instances claim at once without
// waiting for each other or taking the same row.
func (store *Store) ClaimEmail(ctx context.Context, keyID string, now, leaseUntil time.Time, maximumUncertain int) (mailqueue.Claim, bool, error) {
	var claim mailqueue.Claim
	err := store.pool.QueryRow(ctx, `
		WITH due AS (
			SELECT delivery.id
			FROM auth.email_deliveries AS delivery
			WHERE delivery.finished_at IS NULL AND delivery.next_attempt_at <= $1
			  AND delivery.expires_at > $1 AND delivery.key_id = $2
			  AND (delivery.status = 'pending' OR delivery.uncertain_attempts + 1 < $4)
			  AND `+linkStillWorks+`
			ORDER BY delivery.next_attempt_at
			LIMIT 1
			FOR UPDATE OF delivery SKIP LOCKED
		)
		UPDATE auth.email_deliveries AS delivery
		SET status = 'sending', next_attempt_at = $3, attempts = attempts + 1,
		    uncertain_attempts = uncertain_attempts + (status = 'sending')::integer
		FROM due
		WHERE delivery.id = due.id
		RETURNING delivery.id, kind, content, attempts, uncertain_attempts`,
		now, keyID, leaseUntil, maximumUncertain,
	).Scan(&claim.ID, &claim.Kind, &claim.Content, &claim.Attempt, &claim.UncertainAttempts)
	if errors.Is(err, pgx.ErrNoRows) {
		return mailqueue.Claim{}, false, nil
	}
	if err != nil {
		return mailqueue.Claim{}, false, fmt.Errorf("claim email delivery: %w", err)
	}
	return claim, true, nil
}

// RecordEmail implements mailqueue.Store.
func (store *Store) RecordEmail(ctx context.Context, id string, attempt int, outcome mailqueue.Outcome, now time.Time) error {
	var uncertain int
	if outcome.Uncertain {
		uncertain = 1
	}
	var err error
	if outcome.Status == mailqueue.StatusPending {
		_, err = store.pool.Exec(ctx, `
			UPDATE auth.email_deliveries
			SET status = 'pending', next_attempt_at = $3, reason = $4, uncertain_attempts = uncertain_attempts + $5
			WHERE id = $1 AND attempts = $2 AND status = 'sending'`,
			id, attempt, outcome.NextAttemptAt, nullableString(outcome.Reason), uncertain,
		)
	} else {
		_, err = store.pool.Exec(ctx, `
			UPDATE auth.email_deliveries
			SET status = $3, finished_at = $4, content = NULL, reason = $5, uncertain_attempts = uncertain_attempts + $6
			WHERE id = $1 AND attempts = $2 AND status = 'sending'`,
			id, attempt, string(outcome.Status), now, nullableString(outcome.Reason), uncertain,
		)
	}
	if err != nil {
		return fmt.Errorf("record email delivery: %w", err)
	}
	return nil
}

// SettleEmails implements mailqueue.Store. It leaves the attempts in progress alone.
func (store *Store) SettleEmails(ctx context.Context, now time.Time, maximumUncertain int) (mailqueue.Settled, error) {
	var settled mailqueue.Settled
	tag, err := store.pool.Exec(ctx, `
		UPDATE auth.email_deliveries
		SET status = 'uncertain', finished_at = $1, content = NULL, uncertain_attempts = uncertain_attempts + 1
		WHERE status = 'sending' AND next_attempt_at <= $1 AND uncertain_attempts + 1 >= $2`,
		now, maximumUncertain,
	)
	if err != nil {
		return settled, fmt.Errorf("end lost email deliveries: %w", err)
	}
	settled.Uncertain = tag.RowsAffected()
	tag, err = store.pool.Exec(ctx, `
		UPDATE auth.email_deliveries AS delivery
		SET status = 'expired', finished_at = $1, content = NULL
		WHERE delivery.finished_at IS NULL AND (delivery.status = 'pending' OR delivery.next_attempt_at <= $1)
		  AND (delivery.expires_at <= $1 OR NOT `+linkStillWorks+`)`,
		now,
	)
	if err != nil {
		return settled, fmt.Errorf("end expired email deliveries: %w", err)
	}
	settled.Expired = tag.RowsAffected()
	return settled, nil
}

// EmailStatistics implements mailqueue.Store.
func (store *Store) EmailStatistics(ctx context.Context) (mailqueue.Statistics, error) {
	statistics := mailqueue.Statistics{Counts: map[mailqueue.Status]int64{}}
	rows, err := store.pool.Query(ctx, `
		SELECT status, count(*), min(created_at) FILTER (WHERE finished_at IS NULL)
		FROM auth.email_deliveries
		GROUP BY status`)
	if err != nil {
		return statistics, fmt.Errorf("count email deliveries: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var (
			status string
			count  int64
			oldest *time.Time
		)
		if err := rows.Scan(&status, &count, &oldest); err != nil {
			return statistics, fmt.Errorf("read email delivery count: %w", err)
		}
		statistics.Counts[mailqueue.Status(status)] = count
		if oldest != nil && (statistics.OldestWaiting.IsZero() || oldest.Before(statistics.OldestWaiting)) {
			statistics.OldestWaiting = *oldest
		}
	}
	if err := rows.Err(); err != nil {
		return statistics, fmt.Errorf("read email delivery counts: %w", err)
	}
	return statistics, nil
}

var _ mailqueue.Store = (*Store)(nil)
