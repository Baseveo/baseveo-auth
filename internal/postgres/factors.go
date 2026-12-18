package postgres

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/baseveo/baseveo-auth/internal/account"
)

// factorColumns are the columns scanStoredFactor reads, in its order.
const factorColumns = `id::text, user_id::text, friendly_name, factor_type, status, sealed_secret, key_id, last_used_step, created_at, updated_at`

func scanStoredFactor(row pgx.Row) (account.StoredFactor, error) {
	var factor account.StoredFactor
	err := row.Scan(&factor.ID, &factor.UserID, &factor.FriendlyName, &factor.Type, &factor.Status,
		&factor.SealedSecret, &factor.KeyID, &factor.LastUsedStep, &factor.CreatedAt, &factor.UpdatedAt)
	return factor, err
}

// CreateFactor enrols an unverified factor. The user's row is locked meanwhile, so that two
// concurrent enrolments cannot both pass the limit.
func (store *Store) CreateFactor(ctx context.Context, newFactor account.NewFactor, maximum int) (account.Factor, error) {
	var created account.Factor
	err := pgx.BeginFunc(ctx, store.pool, func(transaction pgx.Tx) error {
		_, err := transaction.Exec(ctx, `SELECT FROM auth.users WHERE id = $1::uuid FOR UPDATE`, newFactor.UserID)
		if err != nil {
			return fmt.Errorf("lock user: %w", err)
		}
		_, err = transaction.Exec(ctx, `DELETE FROM auth.mfa_factors WHERE user_id = $1::uuid AND status = 'unverified'`, newFactor.UserID)
		if err != nil {
			return fmt.Errorf("delete unverified factor: %w", err)
		}
		var count int
		err = transaction.QueryRow(ctx, `SELECT count(*) FROM auth.mfa_factors WHERE user_id = $1::uuid`, newFactor.UserID).Scan(&count)
		if err != nil {
			return fmt.Errorf("count factors: %w", err)
		}
		if count >= maximum {
			return account.ErrTooManyFactors
		}
		stored, err := scanStoredFactor(transaction.QueryRow(ctx, `
			INSERT INTO auth.mfa_factors (id, user_id, friendly_name, factor_type, status, sealed_secret, key_id, created_at, updated_at)
			VALUES ($1::uuid, $2::uuid, $3, 'totp', 'unverified', $4, $5, $6, $6)
			RETURNING `+factorColumns,
			newFactor.ID, newFactor.UserID, newFactor.FriendlyName, newFactor.SealedSecret, newFactor.KeyID, newFactor.CreatedAt,
		))
		if isUniqueViolation(err) {
			return account.ErrFactorNameTaken
		}
		if err != nil {
			return fmt.Errorf("insert factor: %w", err)
		}
		created = stored.Factor
		return nil
	})
	if err != nil {
		return account.Factor{}, err
	}
	return created, nil
}

// FindFactor returns a factor of the user.
func (store *Store) FindFactor(ctx context.Context, userID, factorID string) (account.StoredFactor, error) {
	factor, err := scanStoredFactor(store.pool.QueryRow(ctx,
		`SELECT `+factorColumns+` FROM auth.mfa_factors WHERE id = $1::uuid AND user_id = $2::uuid`, factorID, userID))
	if errors.Is(err, pgx.ErrNoRows) || isInvalidID(err) {
		return account.StoredFactor{}, account.ErrFactorNotFound
	}
	if err != nil {
		return account.StoredFactor{}, fmt.Errorf("select factor: %w", err)
	}
	return factor, nil
}

// DeleteFactor removes a factor of the user; its challenges go with it (ON DELETE CASCADE), and
// the recovery codes go with the last verified factor. The user's row is locked meanwhile, as
// ReplaceRecoveryCodes locks it, so that no codes are stored for a user left without a factor.
func (store *Store) DeleteFactor(ctx context.Context, userID, factorID string) error {
	return pgx.BeginFunc(ctx, store.pool, func(transaction pgx.Tx) error {
		_, err := transaction.Exec(ctx, `SELECT FROM auth.users WHERE id = $1::uuid FOR UPDATE`, userID)
		if isInvalidID(err) {
			return account.ErrFactorNotFound
		}
		if err != nil {
			return fmt.Errorf("lock user: %w", err)
		}
		tag, err := transaction.Exec(ctx, `DELETE FROM auth.mfa_factors WHERE id = $1::uuid AND user_id = $2::uuid`, factorID, userID)
		if isInvalidID(err) {
			return account.ErrFactorNotFound
		}
		if err != nil {
			return fmt.Errorf("delete factor: %w", err)
		}
		if tag.RowsAffected() == 0 {
			return account.ErrFactorNotFound
		}
		_, err = transaction.Exec(ctx, `
			DELETE FROM auth.mfa_recovery_codes
			WHERE user_id = $1::uuid
			  AND NOT EXISTS (SELECT FROM auth.mfa_factors WHERE user_id = $1::uuid AND status = 'verified')`,
			userID)
		if err != nil {
			return fmt.Errorf("delete recovery codes: %w", err)
		}
		return nil
	})
}

// DeleteFactors removes every factor of the user, and their recovery codes.
func (store *Store) DeleteFactors(ctx context.Context, userID string) error {
	return pgx.BeginFunc(ctx, store.pool, func(transaction pgx.Tx) error {
		if _, err := transaction.Exec(ctx, `DELETE FROM auth.mfa_factors WHERE user_id = $1::uuid`, userID); err != nil {
			return fmt.Errorf("delete factors: %w", err)
		}
		if _, err := transaction.Exec(ctx, `DELETE FROM auth.mfa_recovery_codes WHERE user_id = $1::uuid`, userID); err != nil {
			return fmt.Errorf("delete recovery codes: %w", err)
		}
		return nil
	})
}

// CreateChallenge stores a challenge, and removes the factor's expired ones so they do not pile up.
func (store *Store) CreateChallenge(ctx context.Context, newChallenge account.NewChallenge) (account.Challenge, error) {
	_, err := store.pool.Exec(ctx, `DELETE FROM auth.mfa_challenges WHERE factor_id = $1::uuid AND expires_at <= $2`,
		newChallenge.FactorID, newChallenge.CreatedAt)
	if err != nil {
		return account.Challenge{}, fmt.Errorf("delete expired challenges: %w", err)
	}
	challenge := account.Challenge{ExpiresAt: newChallenge.ExpiresAt}
	err = store.pool.QueryRow(ctx, `
		INSERT INTO auth.mfa_challenges (factor_id, session_id, created_at, expires_at)
		VALUES ($1::uuid, $2::uuid, $3, $4)
		RETURNING id::text`,
		newChallenge.FactorID, newChallenge.SessionID, newChallenge.CreatedAt, newChallenge.ExpiresAt,
	).Scan(&challenge.ID)
	if err != nil {
		return account.Challenge{}, fmt.Errorf("insert challenge: %w", err)
	}
	return challenge, nil
}

// VerifyChallenge locks the user, then the challenge and its factor, so that two concurrent
// attempts are counted one after the other and a code cannot be accepted twice. A wrong code is
// committed as an attempt; only the match updates the factor.
func (store *Store) VerifyChallenge(ctx context.Context, attempt account.ChallengeAttempt, maximumAttempts int, limit account.FailureLimit, check account.CodeCheck) (account.Factor, error) {
	var (
		verified account.Factor
		// refusal is returned once the transaction is committed: returning it from the
		// transaction would roll back the wrong code just recorded and the expired rows deleted.
		refusal error
	)
	err := pgx.BeginFunc(ctx, store.pool, func(transaction pgx.Tx) error {
		refusal = nil
		limitError, err := lockAndCheckFactorFailures(ctx, transaction, attempt.UserID, attempt.At, limit)
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) || isInvalidID(err) {
				return account.ErrUnknownChallenge
			}
			return err
		}
		if limitError != nil {
			refusal = limitError
			return nil
		}

		var (
			expiresAt      time.Time
			verifiedAt     *time.Time
			failedAttempts int
		)
		err = transaction.QueryRow(ctx, `
			SELECT challenge.expires_at, challenge.verified_at, challenge.failed_attempts
			FROM auth.mfa_challenges AS challenge
			JOIN auth.mfa_factors AS factor ON factor.id = challenge.factor_id
			WHERE challenge.id = $1::uuid AND challenge.factor_id = $2::uuid AND challenge.session_id = $3::uuid
			  AND factor.user_id = $4::uuid
			FOR UPDATE OF challenge, factor`,
			attempt.ChallengeID, attempt.FactorID, attempt.SessionID, attempt.UserID,
		).Scan(&expiresAt, &verifiedAt, &failedAttempts)
		switch {
		case errors.Is(err, pgx.ErrNoRows) || isInvalidID(err):
			return account.ErrUnknownChallenge
		case err != nil:
			return fmt.Errorf("select challenge: %w", err)
		case verifiedAt != nil:
			return account.ErrChallengeUsed
		case !attempt.At.Before(expiresAt):
			return account.ErrChallengeExpired
		case failedAttempts >= maximumAttempts:
			return account.ErrChallengeExhausted
		}

		factor, err := scanStoredFactor(transaction.QueryRow(ctx,
			`SELECT `+factorColumns+` FROM auth.mfa_factors WHERE id = $1::uuid`, attempt.FactorID))
		if err != nil {
			return fmt.Errorf("select factor: %w", err)
		}
		step, matched, err := check(factor)
		if err != nil {
			return err
		}
		if !matched {
			_, err := transaction.Exec(ctx, `UPDATE auth.mfa_challenges SET failed_attempts = failed_attempts + 1 WHERE id = $1::uuid`, attempt.ChallengeID)
			if err != nil {
				return fmt.Errorf("count wrong code: %w", err)
			}
			if err := recordFactorFailure(ctx, transaction, attempt.UserID, attempt.At); err != nil {
				return err
			}
			refusal = account.ErrWrongTOTPCode
			return nil
		}
		if err := clearFactorFailures(ctx, transaction, attempt.UserID); err != nil {
			return err
		}

		_, err = transaction.Exec(ctx, `UPDATE auth.mfa_challenges SET verified_at = $2 WHERE id = $1::uuid`, attempt.ChallengeID, attempt.At)
		if err != nil {
			return fmt.Errorf("mark challenge verified: %w", err)
		}
		updated, err := scanStoredFactor(transaction.QueryRow(ctx, `
			UPDATE auth.mfa_factors
			SET last_used_step = $2,
				updated_at = CASE WHEN status = 'verified' THEN updated_at ELSE $3 END,
				status = 'verified'
			WHERE id = $1::uuid
			RETURNING `+factorColumns,
			attempt.FactorID, step, attempt.At,
		))
		if err != nil {
			return fmt.Errorf("mark factor verified: %w", err)
		}
		verified = updated.Factor
		return nil
	})
	if err != nil {
		return account.Factor{}, err
	}
	if refusal != nil {
		return account.Factor{}, refusal
	}
	return verified, nil
}

// lockAndCheckFactorFailures locks the user's row, so that concurrent codes of one user are
// checked one after the other, deletes their wrong codes older than the window and counts the
// others. It returns a refusal when they reach the limit, and pgx.ErrNoRows for an unknown user.
func lockAndCheckFactorFailures(ctx context.Context, transaction pgx.Tx, userID string, at time.Time, limit account.FailureLimit) (*account.AttemptLimitError, error) {
	err := transaction.QueryRow(ctx, `SELECT true FROM auth.users WHERE id = $1::uuid FOR UPDATE`, userID).Scan(new(bool))
	if err != nil {
		return nil, err
	}
	windowStart := at.Add(-limit.Window)
	_, err = transaction.Exec(ctx, `DELETE FROM auth.factor_failures WHERE user_id = $1::uuid AND failed_at <= $2`, userID, windowStart)
	if err != nil {
		return nil, fmt.Errorf("delete expired factor failures: %w", err)
	}
	var (
		failures int
		oldest   *time.Time
	)
	err = transaction.QueryRow(ctx, `
		SELECT count(*), min(failed_at) FROM auth.factor_failures WHERE user_id = $1::uuid`,
		userID,
	).Scan(&failures, &oldest)
	if err != nil {
		return nil, fmt.Errorf("count factor failures: %w", err)
	}
	if failures >= limit.Maximum && oldest != nil {
		// A refused code is not counted: the user would otherwise stay locked for as long as
		// someone keeps trying.
		return &account.AttemptLimitError{Kind: account.ErrTooManyFactorAttempts, RetryAfter: oldest.Sub(windowStart)}, nil
	}
	return nil, nil
}

func recordFactorFailure(ctx context.Context, transaction pgx.Tx, userID string, at time.Time) error {
	_, err := transaction.Exec(ctx, `INSERT INTO auth.factor_failures (user_id, failed_at) VALUES ($1::uuid, $2)`, userID, at)
	if err != nil {
		return fmt.Errorf("record factor failure: %w", err)
	}
	return nil
}

func clearFactorFailures(ctx context.Context, transaction pgx.Tx, userID string) error {
	_, err := transaction.Exec(ctx, `DELETE FROM auth.factor_failures WHERE user_id = $1::uuid`, userID)
	if err != nil {
		return fmt.Errorf("clear factor failures: %w", err)
	}
	return nil
}
