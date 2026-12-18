package postgres

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/baseveo/baseveo-auth/internal/account"
	"github.com/baseveo/baseveo-auth/internal/encryption"
)

// ReplaceRecoveryCodes stores new recovery codes, digested under the key keyID, in place of the
// user's previous ones. The
// user's row is locked meanwhile, as DeleteFactor locks it, so that the verified factor checked
// here cannot be removed before the codes are stored.
func (store *Store) ReplaceRecoveryCodes(ctx context.Context, userID, keyID string, digests [][]byte, createdAt time.Time) error {
	return pgx.BeginFunc(ctx, store.pool, func(transaction pgx.Tx) error {
		var verified bool
		err := transaction.QueryRow(ctx, `
			SELECT EXISTS (SELECT FROM auth.mfa_factors WHERE user_id = $1::uuid AND status = 'verified')
			FROM auth.users WHERE id = $1::uuid
			FOR UPDATE`,
			userID).Scan(&verified)
		if err != nil {
			return fmt.Errorf("lock user: %w", err)
		}
		if !verified {
			return account.ErrNoVerifiedFactor
		}
		if _, err := transaction.Exec(ctx, `DELETE FROM auth.mfa_recovery_codes WHERE user_id = $1::uuid`, userID); err != nil {
			return fmt.Errorf("delete recovery codes: %w", err)
		}
		_, err = transaction.Exec(ctx, `
			INSERT INTO auth.mfa_recovery_codes (user_id, key_id, digest, created_at)
			SELECT $1::uuid, $2, digest, $4 FROM unnest($3::bytea[]) AS digest`,
			userID, keyID, digests, createdAt)
		if err != nil {
			return fmt.Errorf("insert recovery codes: %w", err)
		}
		return nil
	})
}

// DescribeRecoveryCodes counts the user's unused recovery codes.
func (store *Store) DescribeRecoveryCodes(ctx context.Context, userID string) (account.RecoveryCodes, error) {
	var (
		codes     account.RecoveryCodes
		createdAt *time.Time
	)
	err := store.pool.QueryRow(ctx, `
		SELECT count(*) FILTER (WHERE used_at IS NULL), max(created_at)
		FROM auth.mfa_recovery_codes WHERE user_id = $1::uuid`,
		userID).Scan(&codes.Remaining, &createdAt)
	if err != nil {
		return account.RecoveryCodes{}, fmt.Errorf("count recovery codes: %w", err)
	}
	if createdAt != nil {
		codes.CreatedAt = *createdAt
	}
	return codes, nil
}

// UseRecoveryCode locks the user, so that their codes are checked one after the other, then marks
// an unused code used in one statement: of two concurrent uses, the second finds it used. A code
// matches a candidate digested under the key that stored it.
func (store *Store) UseRecoveryCode(ctx context.Context, userID string, candidates []encryption.KeyedDigest, at time.Time, limit account.FailureLimit) error {
	keyIDs := make([]string, 0, len(candidates))
	digests := make([][]byte, 0, len(candidates))
	for _, candidate := range candidates {
		keyIDs = append(keyIDs, candidate.KeyID)
		digests = append(digests, candidate.Digest)
	}
	// refusal is returned once the transaction is committed, so that the wrong code is counted.
	var refusal error
	err := pgx.BeginFunc(ctx, store.pool, func(transaction pgx.Tx) error {
		refusal = nil
		limitError, err := lockAndCheckFactorFailures(ctx, transaction, userID, at, limit)
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) || isInvalidID(err) {
				return account.ErrWrongRecoveryCode
			}
			return err
		}
		if limitError != nil {
			refusal = limitError
			return nil
		}
		tag, err := transaction.Exec(ctx, `
			UPDATE auth.mfa_recovery_codes SET used_at = $4
			WHERE user_id = $1::uuid AND used_at IS NULL
			  AND (key_id, digest) IN (SELECT * FROM unnest($2::text[], $3::bytea[]))`,
			userID, keyIDs, digests, at)
		if err != nil {
			return fmt.Errorf("use recovery code: %w", err)
		}
		if tag.RowsAffected() == 0 {
			refusal = account.ErrWrongRecoveryCode
			return recordFactorFailure(ctx, transaction, userID, at)
		}
		return clearFactorFailures(ctx, transaction, userID)
	})
	if err != nil {
		return err
	}
	return refusal
}
