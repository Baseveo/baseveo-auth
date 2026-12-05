// Package postgres stores accounts, sessions and refresh tokens in the auth schema.
package postgres

import (
	"context"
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

// CreateUser inserts a user, or returns account.ErrEmailTaken.
func (store *Store) CreateUser(ctx context.Context, newUser account.NewUser) (account.User, error) {
	user := account.User{Email: newUser.Email, CreatedAt: newUser.CreatedAt}
	err := store.pool.QueryRow(ctx, `
		INSERT INTO auth.users (email, password_hash, created_at, updated_at)
		VALUES ($1, $2, $3, $3)
		RETURNING id::text`,
		newUser.Email, newUser.PasswordHash, newUser.CreatedAt,
	).Scan(&user.ID)

	var postgresError *pgconn.PgError
	if errors.As(err, &postgresError) && postgresError.Code == uniqueViolation {
		return account.User{}, account.ErrEmailTaken
	}
	if err != nil {
		return account.User{}, fmt.Errorf("insert user: %w", err)
	}
	return user, nil
}

// FindUserByEmail returns the user with this normalised email, or account.ErrUserNotFound.
func (store *Store) FindUserByEmail(ctx context.Context, email string) (account.StoredUser, error) {
	var user account.StoredUser
	err := store.pool.QueryRow(ctx, `
		SELECT id::text, email, password_hash, created_at
		FROM auth.users
		WHERE email = $1`,
		email,
	).Scan(&user.ID, &user.Email, &user.PasswordHash, &user.CreatedAt)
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
	var user account.User
	err := store.pool.QueryRow(ctx, `
		SELECT id::text, email, created_at
		FROM auth.users
		WHERE id = $1::uuid`,
		id,
	).Scan(&user.ID, &user.Email, &user.CreatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return account.User{}, account.ErrUserNotFound
	}
	if err != nil {
		return account.User{}, fmt.Errorf("select user by id: %w", err)
	}
	return user, nil
}

// ListUsers returns a page of users, newest first, with the number of users matched.
func (store *Store) ListUsers(ctx context.Context, query account.UserQuery) (account.UsersPage, error) {
	// strpos rather than LIKE: the search text is plain, so % and _ must not act as wildcards.
	rows, err := store.pool.Query(ctx, `
		SELECT id::text, email, created_at, count(*) OVER ()
		FROM auth.users
		WHERE $1 = '' OR strpos(email, $1) > 0
		ORDER BY created_at DESC, id
		LIMIT $2 OFFSET $3`,
		query.EmailContains, query.Limit, query.Offset,
	)
	if err != nil {
		return account.UsersPage{}, fmt.Errorf("select users: %w", err)
	}
	page := account.UsersPage{Users: []account.User{}}
	for rows.Next() {
		var user account.User
		if err := rows.Scan(&user.ID, &user.Email, &user.CreatedAt, &page.Total); err != nil {
			rows.Close()
			return account.UsersPage{}, fmt.Errorf("select users: %w", err)
		}
		page.Users = append(page.Users, user)
	}
	if err := rows.Err(); err != nil {
		return account.UsersPage{}, fmt.Errorf("select users: %w", err)
	}
	if len(page.Users) == 0 && query.Offset > 0 {
		// Past the last page the window count is missing: count on its own.
		err := store.pool.QueryRow(ctx, `
			SELECT count(*) FROM auth.users WHERE $1 = '' OR strpos(email, $1) > 0`,
			query.EmailContains,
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
	var postgresError *pgconn.PgError
	if errors.As(err, &postgresError) && postgresError.Code == invalidTextRepresentation {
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

// StartSession opens a session and returns its ID.
func (store *Store) StartSession(ctx context.Context, userID string, createdAt time.Time) (string, error) {
	var sessionID string
	err := store.pool.QueryRow(ctx, `
		INSERT INTO auth.sessions (user_id, created_at)
		VALUES ($1::uuid, $2)
		RETURNING id::text`,
		userID, createdAt,
	).Scan(&sessionID)
	if err != nil {
		return "", fmt.Errorf("insert session: %w", err)
	}
	return sessionID, nil
}

// SaveRefreshToken stores the hash of a new refresh token.
func (store *Store) SaveRefreshToken(ctx context.Context, token account.NewRefreshToken) error {
	_, err := store.pool.Exec(ctx, `
		INSERT INTO auth.refresh_tokens (token_hash, session_id, created_at, expires_at)
		VALUES ($1, $2::uuid, $3, $4)`,
		token.Hash, token.SessionID, token.CreatedAt, token.ExpiresAt,
	)
	if err != nil {
		return fmt.Errorf("insert refresh token: %w", err)
	}
	return nil
}

// UseRefreshToken marks the token as used in a single UPDATE, so that of two concurrent
// requests with the same token only one can succeed.
func (store *Store) UseRefreshToken(ctx context.Context, hash []byte, usedAt time.Time) (account.UsedRefreshToken, error) {
	var used account.UsedRefreshToken
	err := store.pool.QueryRow(ctx, `
		UPDATE auth.refresh_tokens AS token
		SET used_at = $2
		FROM auth.sessions AS session
		WHERE token.token_hash = $1
		  AND token.used_at IS NULL
		  AND session.id = token.session_id
		RETURNING token.session_id::text, session.user_id::text, token.expires_at, session.revoked_at IS NOT NULL`,
		hash, usedAt,
	).Scan(&used.SessionID, &used.UserID, &used.ExpiresAt, &used.SessionRevoked)
	if err == nil {
		return used, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return account.UsedRefreshToken{}, fmt.Errorf("mark refresh token as used: %w", err)
	}

	// Nothing updated: the token is either unknown or already used.
	err = store.pool.QueryRow(ctx,
		"SELECT session_id::text FROM auth.refresh_tokens WHERE token_hash = $1", hash,
	).Scan(&used.SessionID)
	if errors.Is(err, pgx.ErrNoRows) {
		return account.UsedRefreshToken{}, account.ErrRefreshTokenNotFound
	}
	if err != nil {
		return account.UsedRefreshToken{}, fmt.Errorf("select refresh token: %w", err)
	}
	return used, account.ErrRefreshTokenReused
}

// RevokeSession ends a session. Revoking an already revoked session keeps its first revocation time.
func (store *Store) RevokeSession(ctx context.Context, sessionID string, revokedAt time.Time) error {
	_, err := store.pool.Exec(ctx, `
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
