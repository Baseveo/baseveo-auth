// Package postgres stores accounts, sessions and refresh tokens in the auth schema.
package postgres

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/baseveo/baseveo-auth/internal/account"
)

const (
	uniqueViolation           = "23505"
	invalidTextRepresentation = "22P02"
)

// Store implements account.Store on Postgres.
type Store struct {
	pool *pgxpool.Pool
}

// NewStore returns a store using pool. Run Migrate first.
func NewStore(pool *pgxpool.Pool) *Store {
	return &Store{pool: pool}
}

// userColumns are the columns scanUser reads, in its order. The factors come along as a JSON
// array, so that every query that reads a user reads them too; the queries name the table
// users, without an alias.
const userColumns = `id::text, email, password_hash, created_at, updated_at, email_confirmed_at,
	last_sign_in_at, banned_until, deleted_at, new_email, user_metadata, app_metadata, is_anonymous,
	email_change_confirmed_by, session_epoch,
	coalesce((
		SELECT jsonb_agg(jsonb_build_object(
			'id', factor.id, 'friendly_name', factor.friendly_name, 'factor_type', factor.factor_type,
			'status', factor.status, 'created_at', factor.created_at, 'updated_at', factor.updated_at
		) ORDER BY factor.created_at, factor.id)
		FROM auth.mfa_factors AS factor
		WHERE factor.user_id = users.id
	), '[]')`

// factorJSON is a factor as userColumns reads it.
type factorJSON struct {
	ID           string    `json:"id"`
	FriendlyName string    `json:"friendly_name"`
	Type         string    `json:"factor_type"`
	Status       string    `json:"status"`
	CreatedAt    time.Time `json:"created_at"`
	UpdatedAt    time.Time `json:"updated_at"`
}

// scanUser reads a row of userColumns.
func scanUser(row pgx.Row, extra ...any) (account.StoredUser, error) {
	var (
		user                                                   account.StoredUser
		email, passwordHash, newEmail, emailChangeConfirmedBy  *string
		emailConfirmedAt, lastSignInAt, bannedUntil, deletedAt *time.Time
		userMetadata, appMetadata, factors                     []byte
	)
	destinations := append([]any{
		&user.ID, &email, &passwordHash, &user.CreatedAt, &user.UpdatedAt, &emailConfirmedAt,
		&lastSignInAt, &bannedUntil, &deletedAt, &newEmail, &userMetadata, &appMetadata, &user.IsAnonymous,
		&emailChangeConfirmedBy, &user.SessionEpoch, &factors,
	}, extra...)
	if err := row.Scan(destinations...); err != nil {
		return account.StoredUser{}, err
	}
	user.Email = stringOrEmpty(email)
	user.PasswordHash = stringOrEmpty(passwordHash)
	user.NewEmail = stringOrEmpty(newEmail)
	user.EmailChangeConfirmedBy = stringOrEmpty(emailChangeConfirmedBy)
	user.EmailConfirmedAt = timeOrZero(emailConfirmedAt)
	user.LastSignInAt = timeOrZero(lastSignInAt)
	user.BannedUntil = timeOrZero(bannedUntil)
	user.DeletedAt = timeOrZero(deletedAt)
	if err := json.Unmarshal(userMetadata, &user.UserMetadata); err != nil {
		return account.StoredUser{}, fmt.Errorf("read user_metadata: %w", err)
	}
	if err := json.Unmarshal(appMetadata, &user.AppMetadata); err != nil {
		return account.StoredUser{}, fmt.Errorf("read app_metadata: %w", err)
	}
	var readFactors []factorJSON
	if err := json.Unmarshal(factors, &readFactors); err != nil {
		return account.StoredUser{}, fmt.Errorf("read factors: %w", err)
	}
	for _, factor := range readFactors {
		user.Factors = append(user.Factors, account.Factor(factor))
	}
	return user, nil
}

// encodeMetadata gives the JSON text to store, an empty object for nil.
func encodeMetadata(metadata account.Metadata) (string, error) {
	if metadata == nil {
		return "{}", nil
	}
	encoded, err := json.Marshal(metadata)
	if err != nil {
		return "", fmt.Errorf("encode metadata: %w", err)
	}
	return string(encoded), nil
}

// isUniqueViolation reports whether err comes from a unique index, here the email's.
func isUniqueViolation(err error) bool {
	var postgresError *pgconn.PgError
	return errors.As(err, &postgresError) && postgresError.Code == uniqueViolation
}

// isInvalidID reports whether err comes from a text that is not a UUID.
func isInvalidID(err error) bool {
	var postgresError *pgconn.PgError
	return errors.As(err, &postgresError) && postgresError.Code == invalidTextRepresentation
}

// CreateUser inserts a user, or returns account.ErrEmailTaken. app_metadata starts with the
// user's provider.
func (store *Store) CreateUser(ctx context.Context, newUser account.NewUser) (account.User, error) {
	userMetadata, err := encodeMetadata(newUser.UserMetadata)
	if err != nil {
		return account.User{}, err
	}
	stored, err := scanUser(store.pool.QueryRow(ctx, `
		INSERT INTO auth.users (email, password_hash, created_at, updated_at, email_confirmed_at, user_metadata, app_metadata, is_anonymous)
		VALUES ($1, $2, $3, $3, $4, $5::jsonb, jsonb_build_object('provider', $6::text, 'providers', jsonb_build_array($6::text)), $7)
		RETURNING `+userColumns,
		nullableString(newUser.Email), nullableString(newUser.PasswordHash), newUser.CreatedAt, nullableTime(newUser.EmailConfirmedAt),
		userMetadata, newUser.Provider, newUser.IsAnonymous,
	))
	if isUniqueViolation(err) {
		return account.User{}, account.ErrEmailTaken
	}
	if err != nil {
		return account.User{}, fmt.Errorf("insert user: %w", err)
	}
	return stored.User, nil
}

// FindUserByEmail returns the user with this normalised email, or account.ErrUserNotFound.
func (store *Store) FindUserByEmail(ctx context.Context, email string) (account.StoredUser, error) {
	user, err := scanUser(store.pool.QueryRow(ctx, `SELECT `+userColumns+` FROM auth.users WHERE email = $1`, email))
	if errors.Is(err, pgx.ErrNoRows) {
		return account.StoredUser{}, account.ErrUserNotFound
	}
	if err != nil {
		return account.StoredUser{}, fmt.Errorf("select user by email: %w", err)
	}
	return user, nil
}

// FindUserByID returns the user with this ID, or account.ErrUserNotFound.
func (store *Store) FindUserByID(ctx context.Context, id string) (account.User, error) {
	user, err := scanUser(store.pool.QueryRow(ctx, `SELECT `+userColumns+` FROM auth.users WHERE id = $1::uuid`, id))
	if errors.Is(err, pgx.ErrNoRows) || isInvalidID(err) {
		return account.User{}, account.ErrUserNotFound
	}
	if err != nil {
		return account.User{}, fmt.Errorf("select user by id: %w", err)
	}
	return user.User, nil
}

// UpdateUser locks the user's row while change runs, so that concurrent updates apply one
// after the other.
func (store *Store) UpdateUser(ctx context.Context, id string, change func(*account.StoredUser) error, updatedAt time.Time) (account.User, error) {
	var updated account.User
	err := pgx.BeginFunc(ctx, store.pool, func(transaction pgx.Tx) error {
		user, err := scanUser(transaction.QueryRow(ctx, `SELECT `+userColumns+` FROM auth.users WHERE id = $1::uuid FOR UPDATE`, id))
		if errors.Is(err, pgx.ErrNoRows) || isInvalidID(err) {
			return account.ErrUserNotFound
		}
		if err != nil {
			return fmt.Errorf("select user for update: %w", err)
		}
		if err := change(&user); err != nil {
			return err
		}
		if user.EndSessions {
			if err := raiseSessionEpoch(ctx, transaction, id); err != nil {
				return err
			}
			if err := revokeAllSessions(ctx, transaction, id, updatedAt); err != nil {
				return err
			}
		}
		userMetadata, err := encodeMetadata(user.UserMetadata)
		if err != nil {
			return err
		}
		appMetadata, err := encodeMetadata(user.AppMetadata)
		if err != nil {
			return err
		}
		written, err := scanUser(transaction.QueryRow(ctx, `
			UPDATE auth.users
			SET email = $2, new_email = $3, password_hash = $4, email_confirmed_at = $5, banned_until = $6,
				deleted_at = $7, user_metadata = $8::jsonb, app_metadata = $9::jsonb, updated_at = $10, is_anonymous = $11,
				email_change_confirmed_by = $12
			WHERE id = $1::uuid
			RETURNING `+userColumns,
			id, nullableString(user.Email), nullableString(user.NewEmail), nullableString(user.PasswordHash), nullableTime(user.EmailConfirmedAt),
			nullableTime(user.BannedUntil), nullableTime(user.DeletedAt), userMetadata, appMetadata, updatedAt, user.IsAnonymous,
			nullableString(user.EmailChangeConfirmedBy),
		))
		if isUniqueViolation(err) {
			return account.ErrEmailTaken
		}
		if err != nil {
			return fmt.Errorf("update user: %w", err)
		}
		updated = written.User
		return nil
	})
	if err != nil {
		return account.User{}, err
	}
	return updated, nil
}

// RecordSignIn sets last_sign_in_at and, in the same statement, adds the provider to app_metadata.
func (store *Store) RecordSignIn(ctx context.Context, userID, provider string, signedInAt time.Time) (account.User, error) {
	user, err := scanUser(store.pool.QueryRow(ctx, `
		UPDATE auth.users
		SET last_sign_in_at = $3,
			app_metadata = CASE WHEN $2 = '' THEN app_metadata ELSE app_metadata || jsonb_build_object(
				'provider', coalesce(app_metadata->'provider', to_jsonb($2::text)),
				'providers', CASE
					WHEN coalesce(app_metadata->'providers', '[]') ? $2 THEN app_metadata->'providers'
					ELSE coalesce(app_metadata->'providers', '[]') || to_jsonb($2::text)
				END)
			END
		WHERE id = $1::uuid
		RETURNING `+userColumns,
		userID, provider, signedInAt,
	))
	if errors.Is(err, pgx.ErrNoRows) {
		return account.User{}, account.ErrUserNotFound
	}
	if err != nil {
		return account.User{}, fmt.Errorf("record sign-in: %w", err)
	}
	return user.User, nil
}

// DeleteIdentities unlinks every OAuth account of the user.
func (store *Store) DeleteIdentities(ctx context.Context, userID string) error {
	if _, err := store.pool.Exec(ctx, `DELETE FROM auth.identities WHERE user_id = $1::uuid`, userID); err != nil {
		return fmt.Errorf("delete identities: %w", err)
	}
	return nil
}

// DeleteOneTimeTokens removes the user's unused one-time tokens of this purpose.
func (store *Store) DeleteOneTimeTokens(ctx context.Context, userID string, purpose account.Purpose) error {
	_, err := store.pool.Exec(ctx, `
		DELETE FROM auth.one_time_tokens
		WHERE user_id = $1::uuid AND purpose = $2 AND used_at IS NULL`,
		userID, string(purpose),
	)
	if err != nil {
		return fmt.Errorf("delete one-time tokens: %w", err)
	}
	return nil
}

// ListUsers returns a page of users, newest first, with the number of users matched. Softly
// deleted users are left out.
func (store *Store) ListUsers(ctx context.Context, query account.UserQuery) (account.UsersPage, error) {
	// strpos rather than LIKE: the search text is plain, so % and _ must not act as wildcards.
	rows, err := store.pool.Query(ctx, `
		SELECT `+userColumns+`, count(*) OVER ()
		FROM auth.users
		WHERE deleted_at IS NULL AND ($1 = '' OR strpos(email, $1) > 0) AND ($4::boolean IS NULL OR is_anonymous = $4)
		ORDER BY created_at DESC, id
		LIMIT $2 OFFSET $3`,
		query.EmailContains, query.Limit, query.Offset, query.Anonymous,
	)
	if err != nil {
		return account.UsersPage{}, fmt.Errorf("select users: %w", err)
	}
	page := account.UsersPage{Users: []account.User{}}
	for rows.Next() {
		user, err := scanUser(rows, &page.Total)
		if err != nil {
			rows.Close()
			return account.UsersPage{}, fmt.Errorf("select users: %w", err)
		}
		page.Users = append(page.Users, user.User)
	}
	if err := rows.Err(); err != nil {
		return account.UsersPage{}, fmt.Errorf("select users: %w", err)
	}
	if len(page.Users) == 0 && query.Offset > 0 {
		// Past the last page the window count is missing: count on its own.
		err := store.pool.QueryRow(ctx, `
			SELECT count(*) FROM auth.users
			WHERE deleted_at IS NULL AND ($1 = '' OR strpos(email, $1) > 0) AND ($2::boolean IS NULL OR is_anonymous = $2)`,
			query.EmailContains, query.Anonymous,
		).Scan(&page.Total)
		if err != nil {
			return account.UsersPage{}, fmt.Errorf("count users: %w", err)
		}
	}
	return page, nil
}

// DeleteUser removes a user; sessions and refresh tokens go with them (ON DELETE CASCADE).
func (store *Store) DeleteUser(ctx context.Context, id string) error {
	tag, err := store.pool.Exec(ctx, `DELETE FROM auth.users WHERE id = $1::uuid`, id)
	if isInvalidID(err) {
		return account.ErrUserNotFound
	}
	if err != nil {
		return fmt.Errorf("delete user: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return account.ErrUserNotFound
	}
	return nil
}

// sessionMethod is an entry of auth.sessions.authentication_methods.
type sessionMethod struct {
	Method    string `json:"method"`
	Timestamp int64  `json:"timestamp"`
}

// readSessionMethods decodes authentication_methods.
func readSessionMethods(encoded []byte) ([]account.AuthenticationMethod, error) {
	var stored []sessionMethod
	if err := json.Unmarshal(encoded, &stored); err != nil {
		return nil, fmt.Errorf("read authentication methods: %w", err)
	}
	methods := make([]account.AuthenticationMethod, len(stored))
	for index, method := range stored {
		methods[index] = account.AuthenticationMethod{Method: method.Method, Timestamp: time.Unix(method.Timestamp, 0).UTC()}
	}
	return methods, nil
}

// encodeSessionMethod encodes one entry of authentication_methods.
func encodeSessionMethod(method account.AuthenticationMethod) (string, error) {
	encoded, err := json.Marshal(sessionMethod{Method: method.Method, Timestamp: method.Timestamp.Unix()})
	if err != nil {
		return "", fmt.Errorf("encode authentication method: %w", err)
	}
	return string(encoded), nil
}

// startedFrom gives the user $1 of a new session if their epoch is still $5. The lock waits for a
// change that is ending their sessions, then reads the epoch it wrote; and such a change waits for
// the new session, which it then ends.
const startedFrom = "auth.users WHERE id = $1::uuid AND session_epoch = $5 FOR SHARE"

// StartSession opens a session at aal1 and returns it.
func (store *Store) StartSession(ctx context.Context, newSession account.NewSession) (account.Session, error) {
	method, err := encodeSessionMethod(account.AuthenticationMethod{Method: newSession.Method, Timestamp: newSession.CreatedAt})
	if err != nil {
		return account.Session{}, err
	}
	session := account.Session{AAL: account.AAL1}
	var methods []byte
	err = store.pool.QueryRow(ctx, `
		INSERT INTO auth.sessions (user_id, created_at, aal, authentication_methods, reauthenticated_at)
		SELECT id, $2, 'aal1', jsonb_build_array($3::jsonb), $4 FROM `+startedFrom+`
		RETURNING id::text, authentication_methods`,
		newSession.UserID, newSession.CreatedAt, method, nullableTime(newSession.ReauthenticatedAt), newSession.SessionEpoch,
	).Scan(&session.ID, &methods)
	if errors.Is(err, pgx.ErrNoRows) {
		return account.Session{}, account.ErrSessionRevoked
	}
	if err != nil {
		return account.Session{}, fmt.Errorf("insert session: %w", err)
	}
	if session.Methods, err = readSessionMethods(methods); err != nil {
		return account.Session{}, err
	}
	return session, nil
}

// ElevateSession raises an open session to aal2, appends method to its methods, and records
// the method's time as the session's latest fresh proof.
func (store *Store) ElevateSession(ctx context.Context, sessionID string, method account.AuthenticationMethod) (account.Session, error) {
	encoded, err := encodeSessionMethod(method)
	if err != nil {
		return account.Session{}, err
	}
	session := account.Session{ID: sessionID}
	var methods []byte
	err = store.pool.QueryRow(ctx, `
		UPDATE auth.sessions
		SET aal = 'aal2', authentication_methods = authentication_methods || jsonb_build_array($2::jsonb),
			reauthenticated_at = $3
		WHERE id = $1::uuid AND revoked_at IS NULL
		RETURNING aal, authentication_methods`,
		sessionID, encoded, method.Timestamp,
	).Scan(&session.AAL, &methods)
	if errors.Is(err, pgx.ErrNoRows) || isInvalidID(err) {
		return account.Session{}, account.ErrSessionNotFound
	}
	if err != nil {
		return account.Session{}, fmt.Errorf("elevate session: %w", err)
	}
	if session.Methods, err = readSessionMethods(methods); err != nil {
		return account.Session{}, err
	}
	return session, nil
}

// UseReauthentication clears the session's fresh proof in the same statement that checks it,
// so that of two concurrent changes only one can use it.
func (store *Store) UseReauthentication(ctx context.Context, userID, sessionID string, notBefore time.Time) error {
	tag, err := store.pool.Exec(ctx, `
		UPDATE auth.sessions
		SET reauthenticated_at = NULL
		WHERE id = $1::uuid AND user_id = $2::uuid AND revoked_at IS NULL AND reauthenticated_at >= $3`,
		sessionID, userID, notBefore,
	)
	if isInvalidID(err) {
		return account.ErrReauthenticationNeeded
	}
	if err != nil {
		return fmt.Errorf("use session reauthentication: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return account.ErrReauthenticationNeeded
	}
	return nil
}

// SaveRefreshToken stores the hash of a new refresh token.
func (store *Store) SaveRefreshToken(ctx context.Context, token account.NewRefreshToken) error {
	return insertRefreshToken(ctx, store.pool, token)
}

func insertRefreshToken(ctx context.Context, database executor, token account.NewRefreshToken) error {
	_, err := database.Exec(ctx, `
		INSERT INTO auth.refresh_tokens (token_hash, session_id, created_at, expires_at)
		VALUES ($1, $2::uuid, $3, $4)`,
		token.Hash, token.SessionID, token.CreatedAt, token.ExpiresAt,
	)
	if err != nil {
		return fmt.Errorf("insert refresh token: %w", err)
	}
	return nil
}

// UseRefreshToken exchanges a refresh token for its successor in one transaction.
//
// The session's row is locked first. A sign-out updates that row, so it runs either before the
// exchange, which then sees it, or after, and then ends the session with its new token.
func (store *Store) UseRefreshToken(ctx context.Context, hash []byte, successor account.NewRefreshToken, issue func(account.UsedRefreshToken) error) error {
	reused := false
	err := pgx.BeginFunc(ctx, store.pool, func(transaction pgx.Tx) error {
		var (
			used    account.UsedRefreshToken
			userID  string
			methods []byte
		)
		err := transaction.QueryRow(ctx, `
			SELECT session.id::text, session.aal, session.authentication_methods, session.user_id::text,
				session.revoked_at IS NOT NULL
			FROM auth.sessions AS session
			JOIN auth.refresh_tokens AS token ON token.session_id = session.id
			WHERE token.token_hash = $1
			FOR NO KEY UPDATE OF session`,
			hash,
		).Scan(&used.Session.ID, &used.Session.AAL, &methods, &userID, &used.SessionRevoked)
		if errors.Is(err, pgx.ErrNoRows) {
			return account.ErrRefreshTokenNotFound
		}
		if err != nil {
			return fmt.Errorf("lock session of refresh token: %w", err)
		}
		if used.Session.Methods, err = readSessionMethods(methods); err != nil {
			return err
		}

		// Read in its own statement: the one above may have waited for the lock, and would show
		// the token as it was before the wait.
		err = transaction.QueryRow(ctx, `
			SELECT expires_at, used_at IS NOT NULL FROM auth.refresh_tokens WHERE token_hash = $1`,
			hash,
		).Scan(&used.ExpiresAt, &reused)
		if errors.Is(err, pgx.ErrNoRows) {
			return account.ErrRefreshTokenNotFound
		}
		if err != nil {
			return fmt.Errorf("select refresh token: %w", err)
		}
		if reused {
			// No error here, which would undo the revocation.
			return revokeSession(ctx, transaction, used.Session.ID, successor.CreatedAt)
		}

		user, err := scanUser(transaction.QueryRow(ctx, `SELECT `+userColumns+` FROM auth.users WHERE id = $1::uuid`, userID))
		if errors.Is(err, pgx.ErrNoRows) {
			// Deleted meanwhile, and the token with them.
			return account.ErrRefreshTokenNotFound
		}
		if err != nil {
			return fmt.Errorf("select user of refresh token: %w", err)
		}
		used.User = user.User
		if err := issue(used); err != nil {
			return err
		}

		if _, err := transaction.Exec(ctx,
			"UPDATE auth.refresh_tokens SET used_at = $2 WHERE token_hash = $1", hash, successor.CreatedAt,
		); err != nil {
			return fmt.Errorf("mark refresh token as used: %w", err)
		}
		successor.SessionID = used.Session.ID
		return insertRefreshToken(ctx, transaction, successor)
	})
	if err != nil {
		return err
	}
	if reused {
		return account.ErrRefreshTokenReused
	}
	return nil
}

// RevokeSession ends a session. Revoking an already revoked session keeps its first revocation time.
func (store *Store) RevokeSession(ctx context.Context, sessionID string, revokedAt time.Time) error {
	return revokeSession(ctx, store.pool, sessionID, revokedAt)
}

func revokeSession(ctx context.Context, database executor, sessionID string, revokedAt time.Time) error {
	_, err := database.Exec(ctx, `
		UPDATE auth.sessions
		SET revoked_at = $2
		WHERE id = $1::uuid AND revoked_at IS NULL`,
		sessionID, revokedAt,
	)
	if err != nil {
		return fmt.Errorf("revoke session: %w", err)
	}
	return nil
}

// RevokeOtherSessions ends every open session of the user but one.
func (store *Store) RevokeOtherSessions(ctx context.Context, userID, keptSessionID string, revokedAt time.Time) error {
	return pgx.BeginFunc(ctx, store.pool, func(transaction pgx.Tx) error {
		if err := raiseSessionEpoch(ctx, transaction, userID); err != nil {
			return err
		}
		return revokeOtherSessions(ctx, transaction, userID, keptSessionID, revokedAt)
	})
}

// raiseSessionEpoch comes before any change of several sessions of one user. It makes the sign-ins
// under way open no session, see startedFrom. It also locks the user's row: two such changes would
// otherwise lock the sessions in different orders, and PostgreSQL would cancel one as a deadlock.
func raiseSessionEpoch(ctx context.Context, transaction pgx.Tx, userID string) error {
	if _, err := transaction.Exec(ctx, "UPDATE auth.users SET session_epoch = session_epoch + 1 WHERE id = $1::uuid", userID); err != nil {
		return fmt.Errorf("raise session epoch: %w", err)
	}
	return nil
}

// revokeOtherSessions comes after raiseSessionEpoch.
func revokeOtherSessions(ctx context.Context, transaction pgx.Tx, userID, keptSessionID string, revokedAt time.Time) error {
	_, err := transaction.Exec(ctx, `
		UPDATE auth.sessions
		SET revoked_at = $3
		WHERE user_id = $1::uuid AND id <> $2::uuid AND revoked_at IS NULL`,
		userID, keptSessionID, revokedAt,
	)
	if err != nil {
		return fmt.Errorf("revoke other sessions: %w", err)
	}
	return nil
}

// updatePassword replaces the password hash, or returns account.ErrUserNotFound.
func updatePassword(ctx context.Context, database executor, userID, passwordHash string, updatedAt time.Time) error {
	tag, err := database.Exec(ctx, `
		UPDATE auth.users
		SET password_hash = $2, updated_at = $3
		WHERE id = $1::uuid`,
		userID, nullableString(passwordHash), updatedAt,
	)
	if err != nil {
		return fmt.Errorf("update password: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return account.ErrUserNotFound
	}
	return nil
}

// ReplacePasswordHash swaps currentHash for newHash only while the stored hash is still
// currentHash. updated_at stays as it is: the password itself has not changed.
func (store *Store) ReplacePasswordHash(ctx context.Context, userID, currentHash, newHash string) error {
	_, err := store.pool.Exec(ctx, `
		UPDATE auth.users
		SET password_hash = $3
		WHERE id = $1::uuid AND password_hash = $2`,
		userID, currentHash, newHash,
	)
	if err != nil {
		return fmt.Errorf("replace password hash: %w", err)
	}
	return nil
}

// SaveOneTimeToken stores a token in a transaction that locks the user's row, so that two
// concurrent requests cannot both pass the throttle and send two emails.
func (store *Store) SaveOneTimeToken(ctx context.Context, token account.NewOneTimeToken, throttleSince time.Time) error {
	transaction, err := store.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("begin transaction: %w", err)
	}
	if err := saveOneTimeToken(ctx, transaction, token, throttleSince); err != nil {
		if rollbackErr := transaction.Rollback(ctx); rollbackErr != nil {
			return errors.Join(err, fmt.Errorf("roll back: %w", rollbackErr))
		}
		return err
	}
	if err := transaction.Commit(ctx); err != nil {
		return fmt.Errorf("commit one-time token: %w", err)
	}
	return nil
}

func saveOneTimeToken(ctx context.Context, transaction pgx.Tx, token account.NewOneTimeToken, throttleSince time.Time) error {
	var recentlySent bool
	err := transaction.QueryRow(ctx, `
		SELECT EXISTS (
			SELECT FROM auth.one_time_tokens
			WHERE user_id = $1::uuid AND purpose = $2 AND created_at > $3
		)
		FROM auth.users
		WHERE id = $1::uuid
		FOR UPDATE`,
		token.UserID, string(token.Purpose), throttleSince,
	).Scan(&recentlySent)
	if errors.Is(err, pgx.ErrNoRows) {
		return account.ErrUserNotFound
	}
	if err != nil {
		return fmt.Errorf("check recent one-time tokens: %w", err)
	}
	if recentlySent {
		return account.ErrTooManyEmails
	}

	// Only the newest link works: an older one may sit in a mailbox someone else can read.
	_, err = transaction.Exec(ctx, `
		DELETE FROM auth.one_time_tokens
		WHERE user_id = $1::uuid AND purpose = $2 AND used_at IS NULL`,
		token.UserID, string(token.Purpose),
	)
	if err != nil {
		return fmt.Errorf("delete earlier one-time tokens: %w", err)
	}

	return insertOneTimeToken(ctx, transaction, token)
}

// executor runs a statement, in a transaction or on the pool.
type executor interface {
	Exec(ctx context.Context, sql string, arguments ...any) (pgconn.CommandTag, error)
}

func insertOneTimeToken(ctx context.Context, database executor, token account.NewOneTimeToken) error {
	_, err := database.Exec(ctx, `
		INSERT INTO auth.one_time_tokens (token_hash, code_hash, user_id, purpose, email, created_at, expires_at)
		VALUES ($1, $2, $3::uuid, $4, $5, $6, $7)`,
		token.Hash, token.CodeHash, token.UserID, string(token.Purpose), nullableString(token.Email), token.CreatedAt, token.ExpiresAt,
	)
	if err != nil {
		return fmt.Errorf("insert one-time token: %w", err)
	}
	return nil
}

// AddOneTimeToken stores token next to the one SaveOneTimeToken just saved for the same request.
func (store *Store) AddOneTimeToken(ctx context.Context, token account.NewOneTimeToken) error {
	return insertOneTimeToken(ctx, store.pool, token)
}

// UseOneTimeToken marks the token as used in a single UPDATE, so that of two concurrent
// requests with the same link only one can succeed. Only when that fails does it read the token
// again, to say why: the answer explains a refusal and never decides one.
func (store *Store) UseOneTimeToken(ctx context.Context, hash []byte, purpose account.Purpose, usedAt time.Time) (account.UsedOneTimeToken, error) {
	var (
		used  account.UsedOneTimeToken
		email *string
	)
	err := store.pool.QueryRow(ctx, `
		UPDATE auth.one_time_tokens
		SET used_at = $3
		WHERE token_hash = $1 AND purpose = $2 AND used_at IS NULL AND expires_at > $3
		RETURNING user_id::text, email`,
		hash, string(purpose), usedAt,
	).Scan(&used.UserID, &email)
	if errors.Is(err, pgx.ErrNoRows) {
		return account.UsedOneTimeToken{}, store.whyLinkRefused(ctx, hash, purpose)
	}
	if err != nil {
		return account.UsedOneTimeToken{}, fmt.Errorf("mark one-time token as used: %w", err)
	}
	used.Email = stringOrEmpty(email)
	return used, nil
}

// whyLinkRefused tells a used link from an expired or unknown one.
func (store *Store) whyLinkRefused(ctx context.Context, hash []byte, purpose account.Purpose) error {
	var used bool
	err := store.pool.QueryRow(ctx, `
		SELECT used_at IS NOT NULL
		FROM auth.one_time_tokens
		WHERE token_hash = $1 AND purpose = $2`,
		hash, string(purpose),
	).Scan(&used)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		return account.ErrUnknownLink
	case err != nil:
		return fmt.Errorf("read refused one-time token: %w", err)
	case used:
		return account.ErrLinkUsed
	default:
		return account.ErrLinkExpired
	}
}

// RevokeAllSessions ends every open session of the user.
func (store *Store) RevokeAllSessions(ctx context.Context, userID string, revokedAt time.Time) error {
	return pgx.BeginFunc(ctx, store.pool, func(transaction pgx.Tx) error {
		if err := raiseSessionEpoch(ctx, transaction, userID); err != nil {
			return err
		}
		return revokeAllSessions(ctx, transaction, userID, revokedAt)
	})
}

// revokeAllSessions comes after raiseSessionEpoch.
func revokeAllSessions(ctx context.Context, transaction pgx.Tx, userID string, revokedAt time.Time) error {
	_, err := transaction.Exec(ctx, `
		UPDATE auth.sessions
		SET revoked_at = $2
		WHERE user_id = $1::uuid AND revoked_at IS NULL`,
		userID, revokedAt,
	)
	if err != nil {
		return fmt.Errorf("revoke all sessions: %w", err)
	}
	return nil
}

// UseOneTimeCode checks the account's failed codes and uses the code in one statement, then counts
// a failure when the code did not match.
//
// The user's row stays locked meanwhile, so that concurrent guesses on one account run one after
// the other. The statement alone would not be enough: it reads auth.code_failures as of its start,
// so two concurrent guesses could both count 19 failures and both be checked. The per-code limit
// needs no lock, since its counter sits on the token row that the UPDATE rechecks.
func (store *Store) UseOneTimeCode(ctx context.Context, userID string, purpose account.Purpose, codeHash []byte, usedAt time.Time, limits account.CodeLimits) (string, error) {
	windowStart := usedAt.Add(-limits.Window)
	var (
		email string
		// refusal is returned once the transaction is committed: returning it from the
		// transaction would roll back the failure just recorded and the expired rows deleted.
		refusal error
	)
	err := pgx.BeginFunc(ctx, store.pool, func(transaction pgx.Tx) error {
		err := transaction.QueryRow(ctx, `SELECT true FROM auth.users WHERE id = $1::uuid FOR UPDATE`, userID).Scan(new(bool))
		if errors.Is(err, pgx.ErrNoRows) {
			// The user was deleted since the caller found them.
			return account.ErrInvalidLink
		}
		if err != nil {
			return fmt.Errorf("lock user: %w", err)
		}

		var (
			failures      int
			oldestFailure *time.Time
			used          bool
			usedEmail     *string
		)
		// The deletion does not show in the count of the same statement: the count leaves out
		// the same rows with its own condition on failed_at.
		err = transaction.QueryRow(ctx, `
			WITH expired AS (
				DELETE FROM auth.code_failures
				WHERE user_id = $1::uuid AND failed_at <= $6
			), failures AS (
				SELECT count(*) AS total, min(failed_at) AS oldest
				FROM auth.code_failures
				WHERE user_id = $1::uuid AND failed_at > $6
			), used AS (
				UPDATE auth.one_time_tokens
				SET used_at = $4
				WHERE user_id = $1::uuid AND purpose = $2 AND code_hash = $3
				  AND used_at IS NULL AND expires_at > $4 AND failed_code_attempts < $5
				  AND (SELECT total FROM failures) < $7
				RETURNING email
			)
			SELECT failures.total, failures.oldest, EXISTS (SELECT FROM used), (SELECT email FROM used)
			FROM failures`,
			userID, string(purpose), codeHash, usedAt, limits.PerCode, windowStart, limits.PerAccount,
		).Scan(&failures, &oldestFailure, &used, &usedEmail)
		if err != nil {
			return fmt.Errorf("check code failures and use one-time code: %w", err)
		}
		switch {
		case failures >= limits.PerAccount && oldestFailure != nil:
			// A refused attempt is not counted: the account would otherwise stay locked for as
			// long as an attacker keeps trying.
			refusal = &account.TooManyCodeAttemptsError{RetryAfter: oldestFailure.Sub(windowStart)}
			return nil
		case used:
			email = stringOrEmpty(usedEmail)
			return nil
		}

		_, err = transaction.Exec(ctx, `
			UPDATE auth.one_time_tokens
			SET failed_code_attempts = failed_code_attempts + 1
			WHERE user_id = $1::uuid AND purpose = $2 AND used_at IS NULL AND expires_at > $3`,
			userID, string(purpose), usedAt,
		)
		if err != nil {
			return fmt.Errorf("count failed code attempt: %w", err)
		}
		_, err = transaction.Exec(ctx, `INSERT INTO auth.code_failures (user_id, failed_at) VALUES ($1::uuid, $2)`, userID, usedAt)
		if err != nil {
			return fmt.Errorf("record failed code: %w", err)
		}
		refusal = account.ErrInvalidLink
		return nil
	})
	if err != nil {
		return "", err
	}
	if refusal != nil {
		return "", refusal
	}
	return email, nil
}

// SaveOAuthFlow stores an OAuth sign-in waiting for the provider's redirect.
func (store *Store) SaveOAuthFlow(ctx context.Context, flow account.OAuthFlow) error {
	_, err := store.pool.Exec(ctx, `
		INSERT INTO auth.oauth_flows (state_hash, provider, redirect_to, code_challenge, provider_code_verifier, nonce, created_at, expires_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8)`,
		flow.StateHash, flow.Provider, flow.RedirectTo, flow.CodeChallenge, flow.ProviderCodeVerifier, flow.Nonce, flow.CreatedAt, flow.ExpiresAt,
	)
	if err != nil {
		return fmt.Errorf("insert OAuth flow: %w", err)
	}
	return nil
}

// TakeOAuthFlow deletes the flow in the same statement that reads it, so a state works once.
func (store *Store) TakeOAuthFlow(ctx context.Context, stateHash []byte, now time.Time) (account.OAuthFlow, error) {
	flow := account.OAuthFlow{StateHash: stateHash}
	err := store.pool.QueryRow(ctx, `
		DELETE FROM auth.oauth_flows
		WHERE state_hash = $1 AND expires_at > $2
		RETURNING provider, redirect_to, code_challenge, provider_code_verifier, nonce, created_at, expires_at`,
		stateHash, now,
	).Scan(&flow.Provider, &flow.RedirectTo, &flow.CodeChallenge, &flow.ProviderCodeVerifier, &flow.Nonce, &flow.CreatedAt, &flow.ExpiresAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return account.OAuthFlow{}, account.ErrInvalidOAuthState
	}
	if err != nil {
		return account.OAuthFlow{}, fmt.Errorf("take OAuth flow: %w", err)
	}
	return flow, nil
}

// SignInIdentity updates the identity's last sign-in time and returns its user's ID.
func (store *Store) SignInIdentity(ctx context.Context, provider, providerUserID string, signedInAt time.Time) (string, error) {
	var userID string
	err := store.pool.QueryRow(ctx, `
		UPDATE auth.identities
		SET last_sign_in_at = $3
		WHERE provider = $1 AND provider_user_id = $2
		RETURNING user_id::text`,
		provider, providerUserID, signedInAt,
	).Scan(&userID)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", account.ErrUserNotFound
	}
	if err != nil {
		return "", fmt.Errorf("sign in identity: %w", err)
	}
	return userID, nil
}

// LinkIdentity inserts the identity; when a concurrent sign-in linked the same provider
// account first, that link stays.
func (store *Store) LinkIdentity(ctx context.Context, identity account.NewIdentity) error {
	_, err := store.pool.Exec(ctx, `
		INSERT INTO auth.identities (user_id, provider, provider_user_id, email, created_at, last_sign_in_at)
		VALUES ($1::uuid, $2, $3, $4, $5, $5)
		ON CONFLICT (provider, provider_user_id) DO NOTHING`,
		identity.UserID, identity.Provider, identity.ProviderUserID, identity.Email, identity.SignedInAt,
	)
	if err != nil {
		return fmt.Errorf("link identity: %w", err)
	}
	return nil
}

// SaveAuthCode stores the hash of an authorization code.
func (store *Store) SaveAuthCode(ctx context.Context, code account.NewAuthCode) error {
	_, err := store.pool.Exec(ctx, `
		INSERT INTO auth.oauth_codes (code_hash, user_id, code_challenge, created_at, expires_at)
		VALUES ($1, $2::uuid, $3, $4, $5)`,
		code.Hash, code.UserID, code.CodeChallenge, code.CreatedAt, code.ExpiresAt,
	)
	if err != nil {
		return fmt.Errorf("insert authorization code: %w", err)
	}
	return nil
}

// UseAuthCode marks the code as used in a single UPDATE, so that of two concurrent exchanges
// only one can succeed.
func (store *Store) UseAuthCode(ctx context.Context, hash []byte, usedAt time.Time) (account.UsedAuthCode, error) {
	var used account.UsedAuthCode
	err := store.pool.QueryRow(ctx, `
		UPDATE auth.oauth_codes
		SET used_at = $2
		WHERE code_hash = $1 AND used_at IS NULL AND expires_at > $2
		RETURNING user_id::text, code_challenge`,
		hash, usedAt,
	).Scan(&used.UserID, &used.CodeChallenge)
	if errors.Is(err, pgx.ErrNoRows) {
		return account.UsedAuthCode{}, account.ErrInvalidAuthCode
	}
	if err != nil {
		return account.UsedAuthCode{}, fmt.Errorf("mark authorization code as used: %w", err)
	}
	return used, nil
}

// nullableString stores the empty string as NULL.
func nullableString(value string) *string {
	if value == "" {
		return nil
	}
	return &value
}

// nullableTime stores the zero time as NULL.
func nullableTime(value time.Time) *time.Time {
	if value.IsZero() {
		return nil
	}
	return &value
}

func stringOrEmpty(value *string) string {
	if value == nil {
		return ""
	}
	return *value
}

func timeOrZero(value *time.Time) time.Time {
	if value == nil {
		return time.Time{}
	}
	return *value
}

// ReservePasswordAttempt counts a failed sign-in for the address in one transaction that holds
// an advisory lock on the address, so that concurrent attempts are counted one after the other.
// A lock on a row would not do: the address may have no account.
func (store *Store) ReservePasswordAttempt(ctx context.Context, email string, at time.Time, limit account.FailureLimit) error {
	windowStart := at.Add(-limit.Window)
	// refusal is returned once the transaction is committed, so that the expired rows stay deleted.
	var refusal error
	err := pgx.BeginFunc(ctx, store.pool, func(transaction pgx.Tx) error {
		refusal = nil
		_, err := transaction.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('auth.password_failures:' || $1, 0))`, email)
		if err != nil {
			return fmt.Errorf("lock address: %w", err)
		}
		_, err = transaction.Exec(ctx, `DELETE FROM auth.password_failures WHERE email = $1 AND failed_at <= $2`, email, windowStart)
		if err != nil {
			return fmt.Errorf("delete expired password failures: %w", err)
		}
		var (
			failures int
			oldest   *time.Time
		)
		err = transaction.QueryRow(ctx, `SELECT count(*), min(failed_at) FROM auth.password_failures WHERE email = $1`, email).Scan(&failures, &oldest)
		if err != nil {
			return fmt.Errorf("count password failures: %w", err)
		}
		if failures >= limit.Maximum && oldest != nil {
			// A refused attempt is not counted: the address would otherwise stay locked for as
			// long as someone keeps trying.
			refusal = &account.AttemptLimitError{Kind: account.ErrTooManySignInAttempts, RetryAfter: oldest.Sub(windowStart)}
			return nil
		}
		_, err = transaction.Exec(ctx, `INSERT INTO auth.password_failures (email, failed_at) VALUES ($1, $2)`, email, at)
		if err != nil {
			return fmt.Errorf("record password attempt: %w", err)
		}
		return nil
	})
	if err != nil {
		return err
	}
	return refusal
}

// ClearPasswordFailures deletes the address's failed sign-ins after its right password.
func (store *Store) ClearPasswordFailures(ctx context.Context, email string) error {
	_, err := store.pool.Exec(ctx, `DELETE FROM auth.password_failures WHERE email = $1`, email)
	if err != nil {
		return fmt.Errorf("clear password failures: %w", err)
	}
	return nil
}
