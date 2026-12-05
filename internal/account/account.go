// Package account implements sign-up, password sign-in, refresh-token rotation and sign-out,
// plus user administration for service_role callers, and exposes them over HTTP.
package account

import (
	"context"
	"errors"
	"time"
)

// Errors the service returns to callers. Store implementations also return the store errors below.
var (
	ErrInvalidEmail        = errors.New("invalid email address")
	ErrWeakPassword        = errors.New("password too weak")
	ErrEmailTaken          = errors.New("email already registered")
	ErrInvalidCredentials  = errors.New("invalid email or password")
	ErrInvalidRefreshToken = errors.New("invalid or expired refresh token")
	ErrUserNotFound        = errors.New("user not found")
)

// Errors a Store returns when using a refresh token.
var (
	ErrRefreshTokenNotFound = errors.New("refresh token not found")
	// ErrRefreshTokenReused comes with the UsedRefreshToken so the caller can revoke its session.
	ErrRefreshTokenReused = errors.New("refresh token already used")
)

// User is an account holder as other services see them.
type User struct {
	ID        string
	Email     string
	CreatedAt time.Time
}

// StoredUser is a user together with the hash needed to check their password.
type StoredUser struct {
	User
	PasswordHash string
}

// NewUser holds what is needed to register a user. Email is already normalised.
type NewUser struct {
	Email        string
	PasswordHash string
	CreatedAt    time.Time
}

// NewRefreshToken is what the store keeps for a refresh token: its hash, never the token itself.
type NewRefreshToken struct {
	Hash      []byte
	SessionID string
	CreatedAt time.Time
	ExpiresAt time.Time
}

// UserQuery selects a page of users, newest first.
type UserQuery struct {
	// EmailContains keeps the users whose email holds this lowercase text; empty keeps all.
	EmailContains string
	Limit         int
	Offset        int
}

// UsersPage is one page of users with the number of users the query matches in all.
type UsersPage struct {
	Users []User
	Total int
}

// UsedRefreshToken describes a refresh token that was just marked as used.
type UsedRefreshToken struct {
	SessionID      string
	UserID         string
	ExpiresAt      time.Time
	SessionRevoked bool
}

// Store persists users, sessions and refresh tokens.
type Store interface {
	// CreateUser returns ErrEmailTaken when the email is already registered.
	CreateUser(ctx context.Context, newUser NewUser) (User, error)
	// FindUserByEmail returns ErrUserNotFound when no user has this email.
	FindUserByEmail(ctx context.Context, email string) (StoredUser, error)
	// FindUserByID returns ErrUserNotFound when no user has this ID.
	FindUserByID(ctx context.Context, id string) (User, error)
	// ListUsers returns the users the query selects, newest first, then by ID.
	ListUsers(ctx context.Context, query UserQuery) (UsersPage, error)
	// DeleteUser removes the user with their sessions and refresh tokens. It returns
	// ErrUserNotFound when no user has this ID, including when the ID is not a valid one.
	DeleteUser(ctx context.Context, id string) error
	// StartSession opens a session for the user and returns its ID.
	StartSession(ctx context.Context, userID string, createdAt time.Time) (string, error)
	SaveRefreshToken(ctx context.Context, token NewRefreshToken) error
	// UseRefreshToken atomically marks the token as used, so two concurrent calls cannot both
	// succeed. It returns ErrRefreshTokenNotFound for an unknown hash, and ErrRefreshTokenReused,
	// together with the token's session, when the token was already used.
	UseRefreshToken(ctx context.Context, hash []byte, usedAt time.Time) (UsedRefreshToken, error)
	// RevokeSession ends the session; revoking an already revoked session is not an error.
	RevokeSession(ctx context.Context, sessionID string, revokedAt time.Time) error
}
