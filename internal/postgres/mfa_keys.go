package postgres

import (
	"context"
	"fmt"

	"github.com/jackc/pgx/v5"

	"github.com/baseveo/baseveo-auth/internal/mfakeys"
)

// KeyUsage counts, per MFA key, the factors whose secret it sealed and the unused recovery codes
// it digested. Used codes no longer need their key.
func (store *Store) KeyUsage(ctx context.Context) ([]mfakeys.Usage, error) {
	rows, err := store.pool.Query(ctx, `
		SELECT key_id, sum(factors)::int, sum(recovery_codes)::int FROM (
			SELECT key_id, count(*) AS factors, 0 AS recovery_codes FROM auth.mfa_factors GROUP BY key_id
			UNION ALL
			SELECT key_id, 0, count(*) FROM auth.mfa_recovery_codes WHERE used_at IS NULL GROUP BY key_id
		) AS usage
		GROUP BY key_id ORDER BY key_id`)
	if err != nil {
		return nil, fmt.Errorf("count MFA key usage: %w", err)
	}
	usage, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (mfakeys.Usage, error) {
		var key mfakeys.Usage
		err := row.Scan(&key.KeyID, &key.Factors, &key.RecoveryCodes)
		return key, err
	})
	if err != nil {
		return nil, fmt.Errorf("read MFA key usage: %w", err)
	}
	return usage, nil
}

// FactorsToReseal returns at most limit factors sealed under another key than keyID, with an ID
// above afterID, in ID order: a rotation reads the table once, in bounded batches.
func (store *Store) FactorsToReseal(ctx context.Context, keyID, afterID string, limit int) ([]mfakeys.SealedFactor, error) {
	rows, err := store.pool.Query(ctx, `
		SELECT id::text, sealed_secret FROM auth.mfa_factors
		WHERE key_id <> $1 AND ($2 = '' OR id > $2::uuid)
		ORDER BY id LIMIT $3`,
		keyID, afterID, limit)
	if err != nil {
		return nil, fmt.Errorf("select factors to reseal: %w", err)
	}
	factors, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (mfakeys.SealedFactor, error) {
		var factor mfakeys.SealedFactor
		err := row.Scan(&factor.ID, &factor.SealedSecret)
		return factor, err
	})
	if err != nil {
		return nil, fmt.Errorf("read factors to reseal: %w", err)
	}
	return factors, nil
}

// ResealFactor stores sealed in place of previous in one statement: it writes nothing, and
// returns false, when the factor is gone or its secret changed since it was read.
func (store *Store) ResealFactor(ctx context.Context, id string, previous, sealed []byte, keyID string) (bool, error) {
	tag, err := store.pool.Exec(ctx, `
		UPDATE auth.mfa_factors SET sealed_secret = $3, key_id = $4
		WHERE id = $1::uuid AND sealed_secret = $2`,
		id, previous, sealed, keyID)
	if err != nil {
		return false, fmt.Errorf("reseal factor: %w", err)
	}
	return tag.RowsAffected() == 1, nil
}
