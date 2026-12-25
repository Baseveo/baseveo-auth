package postgres

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5/pgconn"

	"github.com/baseveo/baseveo-auth/internal/cleanup"
)

const (
	foreignKeyViolation = "23503"
	// cleanupBatch bounds the rows one statement deletes, so that no statement holds its locks
	// for long.
	cleanupBatch = 10000
)

// cleanupStatements delete one batch of ended rows each: $1 is the policy's EndedBefore, $2 the
// batch size. Sessions come after refresh tokens, since a session whose tokens have all expired
// is over. The session of an application has no such token, and ends at its own expiry; one left
// inactive is kept until then, which gives its holder the precise reason.
var cleanupStatements = []struct {
	name  string
	query string
}{
	{"refresh tokens", `
		DELETE FROM auth.refresh_tokens WHERE token_hash IN (
			SELECT token_hash FROM auth.refresh_tokens WHERE expires_at < $1 LIMIT $2
		)`},
	{"sessions", `
		DELETE FROM auth.sessions WHERE id IN (
			SELECT id FROM auth.sessions WHERE revoked_at < $1
			UNION
			SELECT id FROM auth.sessions WHERE expires_at < $1
			UNION
			SELECT id FROM auth.sessions AS session
			WHERE session.created_at < $1 AND session.revoked_at IS NULL AND session.application IS NULL
			  AND NOT EXISTS (SELECT FROM auth.refresh_tokens AS token WHERE token.session_id = session.id)
			LIMIT $2
		)`},
	{"one-time tokens", `
		DELETE FROM auth.one_time_tokens WHERE token_hash IN (
			SELECT token_hash FROM auth.one_time_tokens WHERE expires_at < $1 OR used_at < $1 LIMIT $2
		)`},
	{"OAuth flows", `
		DELETE FROM auth.oauth_flows WHERE state_hash IN (
			SELECT state_hash FROM auth.oauth_flows WHERE expires_at < $1 LIMIT $2
		)`},
	{"OAuth codes", `
		DELETE FROM auth.oauth_codes WHERE code_hash IN (
			SELECT code_hash FROM auth.oauth_codes WHERE expires_at < $1 OR used_at < $1 LIMIT $2
		)`},
	{"MFA challenges", `
		DELETE FROM auth.mfa_challenges WHERE id IN (
			SELECT id FROM auth.mfa_challenges WHERE expires_at < $1 LIMIT $2
		)`},
	// Their window is far shorter than the cleanup's grace. Failures of an address that is never
	// tried again would otherwise stay forever: they are only deleted when the address is counted.
	{"password failures", `
		DELETE FROM auth.password_failures WHERE ctid IN (
			SELECT ctid FROM auth.password_failures WHERE failed_at < $1 LIMIT $2
		)`},
	// Expired ones too, finished or not: without SMTP_HOST, nothing else ends those left over.
	{"email deliveries", `
		DELETE FROM auth.email_deliveries WHERE id IN (
			SELECT id FROM auth.email_deliveries WHERE finished_at < $1 OR expires_at < $1 LIMIT $2
		)`},
}

// unconfirmedUser selects, in auth.users named users, an account created before $1 that never
// confirmed its address nor signed in, and has no email link still valid at $2. Anonymous users
// and soft-deleted users are left alone.
const unconfirmedUser = `users.email_confirmed_at IS NULL AND users.last_sign_in_at IS NULL
	AND NOT users.is_anonymous AND users.deleted_at IS NULL AND users.created_at < $1
	AND NOT EXISTS (
		SELECT FROM auth.one_time_tokens AS token
		WHERE token.user_id = users.id AND token.used_at IS NULL AND token.expires_at > $2
	)`

// Clean implements cleanup.Store.
func (store *Store) Clean(ctx context.Context, policy cleanup.Policy) (cleanup.Result, error) {
	var (
		result  cleanup.Result
		deleted = []*int64{
			&result.RefreshTokens, &result.Sessions, &result.OneTimeTokens,
			&result.OAuthFlows, &result.OAuthCodes, &result.Challenges, &result.PasswordFailures,
			&result.EmailDeliveries,
		}
	)
	for index, statement := range cleanupStatements {
		count, err := store.deleteInBatches(ctx, statement.query, policy.EndedBefore)
		*deleted[index] = count
		if err != nil {
			return result, fmt.Errorf("delete ended %s: %w", statement.name, err)
		}
	}
	if !policy.UnconfirmedCreatedBefore.IsZero() {
		var err error
		result.UnconfirmedUsers, result.KeptUnconfirmedUsers, err = store.deleteUnconfirmedUsers(ctx, policy)
		if err != nil {
			return result, fmt.Errorf("delete unconfirmed users: %w", err)
		}
	}
	return result, nil
}

// deleteInBatches runs query, which deletes at most $2 rows, until it deletes fewer.
func (store *Store) deleteInBatches(ctx context.Context, query string, endedBefore time.Time) (int64, error) {
	var total int64
	for {
		tag, err := store.pool.Exec(ctx, query, endedBefore, cleanupBatch)
		if err != nil {
			return total, err
		}
		total += tag.RowsAffected()
		if tag.RowsAffected() < cleanupBatch {
			return total, nil
		}
	}
}

// deleteUnconfirmedUsers deletes the users unconfirmedUser selects, one batch at a time in the
// order of their creation. A batch that a foreign key blocks, because a table of the application
// references one of its users without ON DELETE CASCADE, is deleted user by user and the blocked
// users are kept.
func (store *Store) deleteUnconfirmedUsers(ctx context.Context, policy cleanup.Policy) (deleted, kept int64, err error) {
	var (
		afterCreatedAt time.Time
		afterID        = "00000000-0000-0000-0000-000000000000"
	)
	for {
		rows, err := store.pool.Query(ctx, `
			SELECT id::text, created_at FROM auth.users
			WHERE `+unconfirmedUser+` AND (users.created_at, users.id) > ($3, $4::uuid)
			ORDER BY users.created_at, users.id
			LIMIT $5`,
			policy.UnconfirmedCreatedBefore, policy.Now, afterCreatedAt, afterID, cleanupBatch,
		)
		if err != nil {
			return deleted, kept, fmt.Errorf("select unconfirmed users: %w", err)
		}
		var ids []string
		for rows.Next() {
			var id string
			if err := rows.Scan(&id, &afterCreatedAt); err != nil {
				rows.Close()
				return deleted, kept, fmt.Errorf("read unconfirmed user: %w", err)
			}
			ids = append(ids, id)
			afterID = id
		}
		if err := rows.Err(); err != nil {
			return deleted, kept, fmt.Errorf("read unconfirmed users: %w", err)
		}
		if len(ids) == 0 {
			return deleted, kept, nil
		}

		count, err := store.deleteUsersStillUnconfirmed(ctx, ids, policy)
		if isForeignKeyViolation(err) {
			count = 0
			for _, id := range ids {
				one, err := store.deleteUsersStillUnconfirmed(ctx, []string{id}, policy)
				switch {
				case isForeignKeyViolation(err):
					kept++
				case err != nil:
					return deleted, kept, err
				default:
					count += one
				}
			}
		} else if err != nil {
			return deleted, kept, err
		}
		deleted += count
		if len(ids) < cleanupBatch {
			return deleted, kept, nil
		}
	}
}

// deleteUsersStillUnconfirmed deletes those of ids that unconfirmedUser still selects: a user
// who confirmed their address or signed in since the SELECT stays.
func (store *Store) deleteUsersStillUnconfirmed(ctx context.Context, ids []string, policy cleanup.Policy) (int64, error) {
	tag, err := store.pool.Exec(ctx, `
		DELETE FROM auth.users
		WHERE id = ANY($3::uuid[]) AND `+unconfirmedUser,
		policy.UnconfirmedCreatedBefore, policy.Now, ids,
	)
	if err != nil {
		return 0, err
	}
	return tag.RowsAffected(), nil
}

// isForeignKeyViolation reports whether err comes from a foreign key that forbids the deletion.
func isForeignKeyViolation(err error) bool {
	var postgresError *pgconn.PgError
	return errors.As(err, &postgresError) && postgresError.Code == foreignKeyViolation
}

var _ cleanup.Store = (*Store)(nil)
