package account

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/baseveo/baseveo-auth/internal/accesstoken"
)

const refreshTokenBytes = 32

// PasswordHasher hashes passwords and checks them against stored hashes.
type PasswordHasher interface {
	Hash(password string) (string, error)
	Verify(password, encodedHash string) (bool, error)
}

// AccessTokenIssuer signs access tokens.
type AccessTokenIssuer interface {
	Issue(subject accesstoken.Subject) (accesstoken.Token, error)
}

// Dependencies are the collaborators of a Service.
type Dependencies struct {
	Store                Store
	PasswordHasher       PasswordHasher
	AccessTokens         AccessTokenIssuer
	RefreshTokenLifetime time.Duration
	// Now is time.Now in production.
	Now func() time.Time
	// Random is crypto/rand.Reader in production; refresh tokens are drawn from it.
	Random io.Reader
}

// SignedIn is the result of a successful authentication.
type SignedIn struct {
	User                 User
	AccessToken          string
	AccessTokenIssuedAt  time.Time
	AccessTokenExpiresAt time.Time
	RefreshToken         string
}

// Service runs the account use cases.
type Service struct {
	dependencies Dependencies
	// decoyPasswordHash is checked when the email is unknown, so that an unknown email takes as
	// long to reject as a wrong password and response times do not reveal which emails exist.
	decoyPasswordHash string
}

// NewService builds a Service. It hashes a decoy password up front, which takes a moment.
func NewService(dependencies Dependencies) (*Service, error) {
	decoyPasswordHash, err := dependencies.PasswordHasher.Hash("decoy password for unknown emails")
	if err != nil {
		return nil, fmt.Errorf("hash decoy password: %w", err)
	}
	return &Service{dependencies: dependencies, decoyPasswordHash: decoyPasswordHash}, nil
}

// SignUp registers a user and signs them in.
func (service *Service) SignUp(ctx context.Context, email, password string) (SignedIn, error) {
	user, err := service.CreateUser(ctx, email, password)
	if err != nil {
		return SignedIn{}, err
	}
	return service.openSession(ctx, user)
}

// CreateUser registers a user without signing them in, for administrators.
func (service *Service) CreateUser(ctx context.Context, email, password string) (User, error) {
	normalizedEmail, err := normalizeEmail(email)
	if err != nil {
		return User{}, err
	}
	if err := checkPasswordStrength(password); err != nil {
		return User{}, err
	}

	passwordHash, err := service.dependencies.PasswordHasher.Hash(password)
	if err != nil {
		return User{}, fmt.Errorf("hash password: %w", err)
	}

	user, err := service.dependencies.Store.CreateUser(ctx, NewUser{
		Email:        normalizedEmail,
		PasswordHash: passwordHash,
		CreatedAt:    service.dependencies.Now(),
	})
	if err != nil {
		return User{}, fmt.Errorf("create user: %w", err)
	}
	return user, nil
}

// ListUsers returns a page of users, newest first. The email filter ignores case.
func (service *Service) ListUsers(ctx context.Context, query UserQuery) (UsersPage, error) {
	query.EmailContains = strings.ToLower(strings.TrimSpace(query.EmailContains))
	page, err := service.dependencies.Store.ListUsers(ctx, query)
	if err != nil {
		return UsersPage{}, fmt.Errorf("list users: %w", err)
	}
	return page, nil
}

// DeleteUser removes a user and ends their sessions. Access tokens already issued stay valid
// until they expire, as after a sign-out.
func (service *Service) DeleteUser(ctx context.Context, id string) error {
	if err := service.dependencies.Store.DeleteUser(ctx, id); err != nil {
		return fmt.Errorf("delete user: %w", err)
	}
	return nil
}

// SignInWithPassword signs a user in. Unknown emails and wrong passwords both give ErrInvalidCredentials.
func (service *Service) SignInWithPassword(ctx context.Context, email, password string) (SignedIn, error) {
	normalizedEmail, err := normalizeEmail(email)
	if err != nil || len(password) > maximumPasswordBytes {
		return SignedIn{}, ErrInvalidCredentials
	}

	storedUser, err := service.dependencies.Store.FindUserByEmail(ctx, normalizedEmail)
	if errors.Is(err, ErrUserNotFound) {
		if _, verifyErr := service.dependencies.PasswordHasher.Verify(password, service.decoyPasswordHash); verifyErr != nil {
			return SignedIn{}, fmt.Errorf("verify decoy password: %w", verifyErr)
		}
		return SignedIn{}, ErrInvalidCredentials
	}
	if err != nil {
		return SignedIn{}, fmt.Errorf("find user: %w", err)
	}

	matches, err := service.dependencies.PasswordHasher.Verify(password, storedUser.PasswordHash)
	if err != nil {
		return SignedIn{}, fmt.Errorf("verify password: %w", err)
	}
	if !matches {
		return SignedIn{}, ErrInvalidCredentials
	}
	return service.openSession(ctx, storedUser.User)
}

// Refresh exchanges a refresh token for new tokens in the same session. Each refresh token
// works once: presenting a used one revokes the whole session, since it was probably stolen.
func (service *Service) Refresh(ctx context.Context, refreshToken string) (SignedIn, error) {
	now := service.dependencies.Now()

	used, err := service.dependencies.Store.UseRefreshToken(ctx, hashRefreshToken(refreshToken), now)
	switch {
	case errors.Is(err, ErrRefreshTokenReused):
		if revokeErr := service.dependencies.Store.RevokeSession(ctx, used.SessionID, now); revokeErr != nil {
			return SignedIn{}, fmt.Errorf("revoke session after refresh token reuse: %w", revokeErr)
		}
		return SignedIn{}, ErrInvalidRefreshToken
	case errors.Is(err, ErrRefreshTokenNotFound):
		return SignedIn{}, ErrInvalidRefreshToken
	case err != nil:
		return SignedIn{}, fmt.Errorf("use refresh token: %w", err)
	}

	if used.SessionRevoked || !now.Before(used.ExpiresAt) {
		return SignedIn{}, ErrInvalidRefreshToken
	}

	user, err := service.dependencies.Store.FindUserByID(ctx, used.UserID)
	if err != nil {
		return SignedIn{}, fmt.Errorf("find user: %w", err)
	}
	return service.issueTokens(ctx, user, used.SessionID, now)
}

// SignOut revokes the session, so its refresh tokens stop working. Access tokens already
// issued stay valid until they expire.
func (service *Service) SignOut(ctx context.Context, sessionID string) error {
	if err := service.dependencies.Store.RevokeSession(ctx, sessionID, service.dependencies.Now()); err != nil {
		return fmt.Errorf("revoke session: %w", err)
	}
	return nil
}

// CurrentUser returns the user an access token was issued to.
func (service *Service) CurrentUser(ctx context.Context, userID string) (User, error) {
	user, err := service.dependencies.Store.FindUserByID(ctx, userID)
	if err != nil {
		return User{}, fmt.Errorf("find user: %w", err)
	}
	return user, nil
}

func (service *Service) openSession(ctx context.Context, user User) (SignedIn, error) {
	now := service.dependencies.Now()
	sessionID, err := service.dependencies.Store.StartSession(ctx, user.ID, now)
	if err != nil {
		return SignedIn{}, fmt.Errorf("start session: %w", err)
	}
	return service.issueTokens(ctx, user, sessionID, now)
}

func (service *Service) issueTokens(ctx context.Context, user User, sessionID string, now time.Time) (SignedIn, error) {
	randomBytes := make([]byte, refreshTokenBytes)
	if _, err := io.ReadFull(service.dependencies.Random, randomBytes); err != nil {
		return SignedIn{}, fmt.Errorf("generate refresh token: %w", err)
	}
	refreshToken := base64.RawURLEncoding.EncodeToString(randomBytes)

	err := service.dependencies.Store.SaveRefreshToken(ctx, NewRefreshToken{
		Hash:      hashRefreshToken(refreshToken),
		SessionID: sessionID,
		CreatedAt: now,
		ExpiresAt: now.Add(service.dependencies.RefreshTokenLifetime),
	})
	if err != nil {
		return SignedIn{}, fmt.Errorf("save refresh token: %w", err)
	}

	accessToken, err := service.dependencies.AccessTokens.Issue(accesstoken.Subject{
		UserID:    user.ID,
		Email:     user.Email,
		SessionID: sessionID,
	})
	if err != nil {
		return SignedIn{}, fmt.Errorf("issue access token: %w", err)
	}

	return SignedIn{
		User:                 user,
		AccessToken:          accessToken.Value,
		AccessTokenIssuedAt:  now.Truncate(time.Second),
		AccessTokenExpiresAt: accessToken.ExpiresAt,
		RefreshToken:         refreshToken,
	}, nil
}

// hashRefreshToken uses SHA-256 rather than a slow hash: refresh tokens carry 256 random bits,
// so they cannot be guessed, and the hash only protects them if the database leaks.
func hashRefreshToken(refreshToken string) []byte {
	sum := sha256.Sum256([]byte(refreshToken))
	return sum[:]
}
