package postgres

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/baseveo/baseveo-auth/internal/account"
)

// Every change of a session's credentials locks the session's row first, as a sign-out does. They
// therefore apply one after the other, and none can follow the end of the session.

// StartApplicationSession opens a session with its first credential, which is in use at once.
func (store *Store) StartApplicationSession(ctx context.Context, newSession account.NewApplicationSession) error {
	method, err := encodeSessionMethod(account.AuthenticationMethod{Method: newSession.Method, Timestamp: newSession.CreatedAt})
	if err != nil {
		return err
	}
	tag, err := store.pool.Exec(ctx, `
		WITH session AS (
			INSERT INTO auth.sessions (user_id, created_at, authentication_methods, application, last_used_at, expires_at)
			SELECT id, $2, jsonb_build_array($3::jsonb), $6, $2, $7 FROM `+startedFrom+`
			RETURNING id, authentication_methods
		)
		INSERT INTO auth.session_credentials
			(credential_hash, session_id, aal, authentication_methods, reauthenticated_at, created_at, first_used_at)
		SELECT $8, session.id, 'aal1', session.authentication_methods, $4, $2, $2 FROM session`,
		newSession.UserID, newSession.CreatedAt, method, nullableTime(newSession.ReauthenticatedAt), newSession.SessionEpoch,
		newSession.Application, newSession.ExpiresAt, newSession.CredentialHash,
	)
	if err != nil {
		return fmt.Errorf("insert application session: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return account.ErrSessionRevoked
	}
	return nil
}

// FindCredential reads the credential, its session and its user in one statement, so that a check
// sees them at a single moment. It runs for every request of an application: it reads three rows
// by their keys and locks none.
func (store *Store) FindCredential(ctx context.Context, hash []byte) (account.CheckedCredential, error) {
	var (
		checked                            account.CheckedCredential
		methods, userMetadata, appMetadata []byte
		email                              *string
		bannedUntil, deletedAt             *time.Time
	)
	err := store.pool.QueryRow(ctx, `
		SELECT credential.id::text, credential.aal, credential.authentication_methods,
			credential.first_used_at IS NULL, credential.replaced_at IS NOT NULL,
			session.id::text, session.application, session.revoked_at IS NOT NULL, session.last_used_at, session.expires_at,
			users.id::text, users.email, users.banned_until, users.deleted_at, users.user_metadata, users.app_metadata, users.is_anonymous
		FROM auth.session_credentials AS credential
		JOIN auth.sessions AS session ON session.id = credential.session_id
		JOIN auth.users AS users ON users.id = session.user_id
		WHERE credential.credential_hash = $1`,
		hash,
	).Scan(
		&checked.ID, &checked.Session.AAL, &methods, &checked.Waiting, &checked.Replaced,
		&checked.Session.ID, &checked.Application, &checked.Revoked, &checked.LastUsedAt, &checked.ExpiresAt,
		&checked.User.ID, &email, &bannedUntil, &deletedAt, &userMetadata, &appMetadata, &checked.User.IsAnonymous,
	)
	if errors.Is(err, pgx.ErrNoRows) {
		return account.CheckedCredential{}, account.ErrUnknownSession
	}
	if err != nil {
		return account.CheckedCredential{}, fmt.Errorf("select session credential: %w", err)
	}
	if checked.Session.Methods, err = readSessionMethods(methods); err != nil {
		return account.CheckedCredential{}, err
	}
	if err := json.Unmarshal(userMetadata, &checked.User.UserMetadata); err != nil {
		return account.CheckedCredential{}, fmt.Errorf("read user_metadata: %w", err)
	}
	if err := json.Unmarshal(appMetadata, &checked.User.AppMetadata); err != nil {
		return account.CheckedCredential{}, fmt.Errorf("read app_metadata: %w", err)
	}
	checked.User.Email = stringOrEmpty(email)
	checked.User.BannedUntil = timeOrZero(bannedUntil)
	checked.User.DeletedAt = timeOrZero(deletedAt)
	return checked, nil
}

// lockedCredential is a credential read while its session is locked.
type lockedCredential struct {
	sessionID string
	expiresAt time.Time
	waiting   bool
}

// lockCredential locks the session of a credential, then reads the credential. An ended session
// gives account.ErrApplicationSessionEnded, a replaced credential account.ErrCredentialReplaced.
func lockCredential(ctx context.Context, transaction pgx.Tx, credentialID string) (lockedCredential, error) {
	var (
		locked            lockedCredential
		revoked, replaced bool
	)
	err := transaction.QueryRow(ctx, `
		SELECT session.id::text, session.expires_at, session.revoked_at IS NOT NULL
		FROM auth.sessions AS session
		JOIN auth.session_credentials AS credential ON credential.session_id = session.id
		WHERE credential.id = $1::uuid
		FOR NO KEY UPDATE OF session`,
		credentialID,
	).Scan(&locked.sessionID, &locked.expiresAt, &revoked)
	if errors.Is(err, pgx.ErrNoRows) || isInvalidID(err) {
		return lockedCredential{}, account.ErrApplicationSessionEnded
	}
	if err != nil {
		return lockedCredential{}, fmt.Errorf("lock session of credential: %w", err)
	}
	if revoked {
		return lockedCredential{}, account.ErrApplicationSessionEnded
	}

	// In its own statement, to see what was committed while the one above waited for the lock.
	err = transaction.QueryRow(ctx, `
		SELECT first_used_at IS NULL, replaced_at IS NOT NULL FROM auth.session_credentials WHERE id = $1::uuid`,
		credentialID,
	).Scan(&locked.waiting, &replaced)
	if errors.Is(err, pgx.ErrNoRows) {
		return lockedCredential{}, account.ErrApplicationSessionEnded
	}
	if err != nil {
		return lockedCredential{}, fmt.Errorf("select credential: %w", err)
	}
	if replaced {
		return lockedCredential{}, account.ErrCredentialReplaced
	}
	return locked, nil
}

// ActivateCredential puts a waiting credential in use and replaces the previous one.
func (store *Store) ActivateCredential(ctx context.Context, credentialID string, at time.Time) error {
	return pgx.BeginFunc(ctx, store.pool, func(transaction pgx.Tx) error {
		locked, err := lockCredential(ctx, transaction, credentialID)
		if err != nil {
			return err
		}
		if !locked.waiting {
			// Another request of the same browser came first.
			return nil
		}
		if _, err := transaction.Exec(ctx, `
			UPDATE auth.session_credentials SET replaced_at = $3
			WHERE session_id = $1::uuid AND id <> $2::uuid AND replaced_at IS NULL`,
			locked.sessionID, credentialID, at,
		); err != nil {
			return fmt.Errorf("replace previous credential: %w", err)
		}
		if _, err := transaction.Exec(ctx,
			"UPDATE auth.session_credentials SET first_used_at = $2 WHERE id = $1::uuid", credentialID, at,
		); err != nil {
			return fmt.Errorf("mark credential as used: %w", err)
		}
		return nil
	})
}

// RecordSessionUse writes the last use of the session unless it was written after notAfter. It
// skips a session that another transaction holds: that request records the use, or ends it.
func (store *Store) RecordSessionUse(ctx context.Context, sessionID string, at, notAfter time.Time) error {
	_, err := store.pool.Exec(ctx, `
		UPDATE auth.sessions SET last_used_at = $2
		WHERE id = (
			SELECT id FROM auth.sessions
			WHERE id = $1::uuid AND revoked_at IS NULL AND last_used_at <= $3
			FOR NO KEY UPDATE SKIP LOCKED
		)`,
		sessionID, at, notAfter,
	)
	if err != nil {
		return fmt.Errorf("update last use of session: %w", err)
	}
	return nil
}

// ElevateCredential adds an aal2 credential that waits for its first use, in place of one that was
// already waiting, and returns when the session ends.
func (store *Store) ElevateCredential(ctx context.Context, elevation account.CredentialElevation) (time.Time, error) {
	method, err := encodeSessionMethod(elevation.Method)
	if err != nil {
		return time.Time{}, err
	}
	var expiresAt time.Time
	err = pgx.BeginFunc(ctx, store.pool, func(transaction pgx.Tx) error {
		locked, err := lockCredential(ctx, transaction, elevation.CredentialID)
		if err != nil {
			return err
		}
		expiresAt = locked.expiresAt
		if _, err := transaction.Exec(ctx, `
			UPDATE auth.session_credentials SET replaced_at = $2
			WHERE session_id = $1::uuid AND first_used_at IS NULL AND replaced_at IS NULL`,
			locked.sessionID, elevation.Method.Timestamp,
		); err != nil {
			return fmt.Errorf("replace waiting credential: %w", err)
		}
		if _, err := transaction.Exec(ctx, `
			INSERT INTO auth.session_credentials
				(credential_hash, session_id, aal, authentication_methods, reauthenticated_at, created_at)
			SELECT $2, session_id, 'aal2', authentication_methods || jsonb_build_array($3::jsonb), $4, $4
			FROM auth.session_credentials WHERE id = $1::uuid`,
			elevation.CredentialID, elevation.Hash, method, elevation.Method.Timestamp,
		); err != nil {
			return fmt.Errorf("insert elevated credential: %w", err)
		}
		return nil
	})
	return expiresAt, err
}

// UseCredentialReauthentication clears the credential's fresh proof in the same statement that
// checks it, so that a proof covers one change.
func (store *Store) UseCredentialReauthentication(ctx context.Context, userID, credentialID string, notBefore time.Time) error {
	tag, err := store.pool.Exec(ctx, `
		UPDATE auth.session_credentials AS credential
		SET reauthenticated_at = NULL
		FROM auth.sessions AS session
		WHERE credential.id = $1::uuid AND session.id = credential.session_id AND session.user_id = $2::uuid
		  AND session.revoked_at IS NULL AND credential.replaced_at IS NULL AND credential.reauthenticated_at >= $3`,
		credentialID, userID, notBefore,
	)
	if err != nil && !isInvalidID(err) {
		return fmt.Errorf("use fresh proof of credential: %w", err)
	}
	if err != nil || tag.RowsAffected() == 0 {
		return account.ErrReauthenticationNeeded
	}
	return nil
}

// ChangePassword writes the password, ends the user's other sessions and, in the session of an
// application, replaces the credential, all in one transaction. It returns when that session
// ends, and the zero time for a session with tokens.
func (store *Store) ChangePassword(ctx context.Context, change account.PasswordChange) (time.Time, error) {
	var expiresAt time.Time
	err := pgx.BeginFunc(ctx, store.pool, func(transaction pgx.Tx) error {
		if err := raiseSessionEpoch(ctx, transaction, change.UserID); err != nil {
			return err
		}
		if err := updatePassword(ctx, transaction, change.UserID, change.PasswordHash, change.ChangedAt); err != nil {
			return err
		}
		if err := revokeOtherSessions(ctx, transaction, change.UserID, change.SessionID, change.ChangedAt); err != nil {
			return err
		}
		if change.CredentialID == "" {
			return nil
		}
		locked, err := lockCredential(ctx, transaction, change.CredentialID)
		if err != nil {
			return err
		}
		expiresAt = locked.expiresAt
		if _, err := transaction.Exec(ctx, `
			UPDATE auth.session_credentials SET replaced_at = $2 WHERE session_id = $1::uuid AND replaced_at IS NULL`,
			locked.sessionID, change.ChangedAt,
		); err != nil {
			return fmt.Errorf("replace credentials: %w", err)
		}
		if _, err := transaction.Exec(ctx, `
			INSERT INTO auth.session_credentials
				(credential_hash, session_id, aal, authentication_methods, created_at, first_used_at)
			SELECT $2, session_id, aal, authentication_methods, $3, $3
			FROM auth.session_credentials WHERE id = $1::uuid`,
			change.CredentialID, change.NewCredentialHash, change.ChangedAt,
		); err != nil {
			return fmt.Errorf("insert new credential: %w", err)
		}
		return nil
	})
	return expiresAt, err
}
