package account

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/baseveo/baseveo-auth/internal/accesstoken"
)

// The server of a server-rendered application signs users in for their browser, which holds one
// opaque credential in a cookie. The gateway has it checked here on every request, so that the
// application holds no token and a sign-out applies at once.

const (
	// credentialPrefix marks a credential, so that the gateway tells it from an access token and
	// secret scanners recognize it.
	credentialPrefix = "bvs_"
	credentialBytes  = 32
	// SessionActivityInterval is how often the last use of a session is written at most. A session
	// can end that much before its full inactivity limit, never after.
	SessionActivityInterval = 5 * time.Minute

	// DefaultApplicationSessionInactivity ends a session that is not used.
	DefaultApplicationSessionInactivity = 7 * 24 * time.Hour
	// DefaultApplicationSessionLifetime ends a session however active it is.
	DefaultApplicationSessionLifetime = 30 * 24 * time.Hour
)

// ErrInvalidSession is the kind of every refusal of a session credential.
var ErrInvalidSession = errors.New("invalid session")

// Precise refusals of a session credential. Beyond ErrUnknownSession, they are only given to who
// holds a genuine credential of the calling application.
var (
	ErrUnknownSession          = &ReasonError{Kind: ErrInvalidSession, Reason: "unknown_session", Message: "unknown session: sign in"}
	ErrSessionExpired          = &ReasonError{Kind: ErrInvalidSession, Reason: "session_expired", Message: "the session expired: sign in again"}
	ErrApplicationSessionEnded = &ReasonError{Kind: ErrInvalidSession, Reason: "session_revoked", Message: "the session was signed out: sign in again"}
	ErrCredentialReplaced      = &ReasonError{Kind: ErrInvalidSession, Reason: "session_replaced", Message: "this session has a newer credential: use it, or sign in again"}
)

// ApplicationSession is what an application keeps of a session, instead of tokens.
type ApplicationSession struct {
	// Credential is the secret of the browser's cookie. Only its hash is stored.
	Credential string
	ExpiresAt  time.Time
}

// NewApplicationSession opens the session of an application with its first credential.
type NewApplicationSession struct {
	NewSession
	Application    string
	ExpiresAt      time.Time
	CredentialHash []byte
}

// CheckedCredential is a stored credential with its session and what claims need of its user.
type CheckedCredential struct {
	ID string
	// Session holds the level and methods of the credential.
	Session     Session
	Application string
	// Waiting is true until the credential is first used.
	Waiting    bool
	Replaced   bool
	Revoked    bool
	LastUsedAt time.Time
	ExpiresAt  time.Time
	User       User
}

// CredentialElevation raises a session with a new credential, at aal2.
type CredentialElevation struct {
	// CredentialID is the credential of the request, whose methods the new one takes over.
	CredentialID string
	Method       AuthenticationMethod
	Hash         []byte
}

// PasswordChange is a new password and what it does to the user's sessions.
type PasswordChange struct {
	UserID       string
	PasswordHash string
	// SessionID is the only session that stays open.
	SessionID string
	ChangedAt time.Time
	// CredentialID, for the session of an application, is the credential of the request. The
	// credential of hash NewCredentialHash replaces it at once, since it may be what was stolen.
	CredentialID      string
	NewCredentialHash []byte
}

// UpdatedUser is a user after UpdateUser.
type UpdatedUser struct {
	User
	// ApplicationSession holds the new credential after a password change in the session of an
	// application; nil otherwise.
	ApplicationSession *ApplicationSession
}

// ForApplication returns the service for the sign-ins of an application's server: they open
// sessions with a credential and give no token.
func (service *Service) ForApplication(name string) *Service {
	copied := *service
	copied.application = name
	return &copied
}

// RealtimeTokenLifetime is how long the page of an application can present its realtime token.
const RealtimeTokenLifetime = 5 * time.Minute

// RealtimeToken gives the page of an application a token that only realtime accepts, since the
// page connects to it without the application's server. claims are those CheckSession just gave.
// The token names the credential of the request, which realtime checks again when it receives it and then every
// few seconds.
func (service *Service) RealtimeToken(claims accesstoken.Claims) (accesstoken.Token, error) {
	token, err := service.dependencies.AccessTokens.IssueForRealtime(claims, service.endOfToken(claims, RealtimeTokenLifetime))
	if err != nil {
		return accesstoken.Token{}, fmt.Errorf("issue realtime token: %w", err)
	}
	return token, nil
}

// FunctionTokenLifetime is how long an edge function can act for the user of an application. A
// function answers in 150 seconds at most.
const FunctionTokenLifetime = 5 * time.Minute

// FunctionToken gives the gateway an access token for the edge function that a session calls, so
// that the function acts as the user and never sees the session. claims are those CheckSession
// just gave.
func (service *Service) FunctionToken(claims accesstoken.Claims) (accesstoken.Token, error) {
	token, err := service.dependencies.AccessTokens.IssueForFunction(claims, service.endOfToken(claims, FunctionTokenLifetime))
	if err != nil {
		return accesstoken.Token{}, fmt.Errorf("issue function token: %w", err)
	}
	return token, nil
}

// endOfToken is the end of a token issued now for a session: never after the session's own.
func (service *Service) endOfToken(claims accesstoken.Claims, lifetime time.Duration) time.Time {
	expiresAt := service.dependencies.Now().Add(lifetime)
	if claims.ExpiresAt != nil && claims.ExpiresAt.Before(expiresAt) {
		return claims.ExpiresAt.Time
	}
	return expiresAt
}

// newCredential draws a credential and gives its hash.
func (service *Service) newCredential() (string, []byte, error) {
	secret, err := service.randomToken()
	if err != nil {
		return "", nil, fmt.Errorf("generate session credential: %w", err)
	}
	credential := credentialPrefix + secret
	return credential, hashToken(credential), nil
}

// wellFormedCredential spares the database values that cannot be credentials.
func wellFormedCredential(value string) bool {
	secret, found := strings.CutPrefix(value, credentialPrefix)
	if !found || len(secret) != base64.RawURLEncoding.EncodedLen(credentialBytes) {
		return false
	}
	_, err := base64.RawURLEncoding.Strict().DecodeString(secret)
	return err == nil
}

// startApplicationSession opens a session of the service's application.
func (service *Service) startApplicationSession(ctx context.Context, user User, newSession NewSession) (SignedIn, error) {
	credential, hash, err := service.newCredential()
	if err != nil {
		return SignedIn{}, err
	}
	expiresAt := newSession.CreatedAt.Add(service.dependencies.ApplicationSessionLifetime)
	err = service.dependencies.Store.StartApplicationSession(ctx, NewApplicationSession{
		NewSession: newSession, Application: service.application, ExpiresAt: expiresAt, CredentialHash: hash,
	})
	if errors.Is(err, ErrSessionRevoked) {
		return SignedIn{}, err
	}
	if err != nil {
		return SignedIn{}, fmt.Errorf("start application session: %w", err)
	}
	return SignedIn{User: user, ApplicationSession: &ApplicationSession{Credential: credential, ExpiresAt: expiresAt}}, nil
}

// elevate raises the caller's session to aal2 after a second factor, and returns new tokens for
// it, or a new credential for the session of an application. The caller's own token or credential
// stays at its level: the token until it expires, the credential until the new one is used.
func (service *Service) elevate(ctx context.Context, caller Caller, method AuthenticationMethod) (SignedIn, error) {
	if caller.CredentialID == "" {
		session, err := service.dependencies.Store.ElevateSession(ctx, caller.SessionID, method)
		if errors.Is(err, ErrSessionNotFound) {
			return SignedIn{}, err
		}
		if err != nil {
			return SignedIn{}, fmt.Errorf("elevate session: %w", err)
		}
		user, err := service.findActiveUser(ctx, caller.UserID)
		if err != nil {
			return SignedIn{}, err
		}
		return service.issueTokens(ctx, user, session, method.Timestamp)
	}

	user, err := service.findActiveUser(ctx, caller.UserID)
	if err != nil {
		return SignedIn{}, err
	}
	credential, hash, err := service.newCredential()
	if err != nil {
		return SignedIn{}, err
	}
	expiresAt, err := service.dependencies.Store.ElevateCredential(ctx, CredentialElevation{CredentialID: caller.CredentialID, Method: method, Hash: hash})
	if errors.Is(err, ErrInvalidSession) {
		return SignedIn{}, err
	}
	if err != nil {
		return SignedIn{}, fmt.Errorf("elevate session credential: %w", err)
	}
	return SignedIn{User: user, ApplicationSession: &ApplicationSession{Credential: credential, ExpiresAt: expiresAt}}, nil
}

// CheckSession tells the gateway who holds credential, which application presents. It is called
// for every request of an application, and its answer is never kept: a session that was ended is
// refused by every check that starts afterwards.
//
// The first use of a waiting credential replaces the previous one.
func (service *Service) CheckSession(ctx context.Context, application, credential string) (accesstoken.Claims, error) {
	if application == "" || !wellFormedCredential(credential) {
		return accesstoken.Claims{}, ErrUnknownSession
	}
	now := service.dependencies.Now()
	checked, err := service.dependencies.Store.FindCredential(ctx, hashToken(credential))
	if errors.Is(err, ErrUnknownSession) {
		return accesstoken.Claims{}, err
	}
	if err != nil {
		return accesstoken.Claims{}, fmt.Errorf("find session credential: %w", err)
	}

	switch {
	case checked.Application != application:
		// Said as for any unknown value: an application learns nothing about another one's.
		return accesstoken.Claims{}, ErrUnknownSession
	case checked.Revoked, checked.User.bannedAt(now), !checked.User.DeletedAt.IsZero():
		// A ban and a soft deletion are written just before they end the sessions.
		return accesstoken.Claims{}, ErrApplicationSessionEnded
	case !now.Before(checked.ExpiresAt), !now.Before(checked.LastUsedAt.Add(service.dependencies.ApplicationSessionInactivity)):
		return accesstoken.Claims{}, ErrSessionExpired
	case checked.Replaced:
		return accesstoken.Claims{}, ErrCredentialReplaced
	}

	if checked.Waiting {
		err := service.dependencies.Store.ActivateCredential(ctx, checked.ID, now)
		if errors.Is(err, ErrInvalidSession) {
			return accesstoken.Claims{}, err
		}
		if err != nil {
			return accesstoken.Claims{}, fmt.Errorf("activate session credential: %w", err)
		}
	}
	if notAfter := now.Add(-SessionActivityInterval); !checked.LastUsedAt.After(notAfter) {
		// The session is valid whether or not this is written: at worst it ends early.
		if err := service.dependencies.Store.RecordSessionUse(ctx, checked.Session.ID, now, notAfter); err != nil {
			slog.ErrorContext(ctx, "record session use", "session_id", checked.Session.ID, "error", err)
		}
	}

	claims := service.dependencies.AccessTokens.Claims(service.subject(checked.User, checked.Session), now, checked.ExpiresAt)
	claims.CredentialID = checked.ID
	return claims, nil
}
