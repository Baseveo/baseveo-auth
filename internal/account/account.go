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
	ErrEmailDisabled       = errors.New("email sending is not configured")
	ErrEmailNotConfirmed   = errors.New("email address not confirmed")
	ErrInvalidLink         = errors.New("invalid, used or expired link")
	ErrUserBanned          = errors.New("this user is banned")
	ErrLinksDisabled       = errors.New("links need SITE_URL, which is not configured")
	ErrInvalidLinkType     = errors.New("unknown link type")
	ErrSignUpDisabled      = errors.New("sign-up is disabled: accounts are created by invitation or by an administrator")
)

// OAuth errors.
var (
	ErrUnknownProvider          = errors.New("unknown or unconfigured OAuth provider")
	ErrRedirectNotAllowed       = errors.New("redirect_to is not an allowed URL")
	ErrInvalidCodeChallenge     = errors.New("code_challenge must be an S256 PKCE challenge")
	ErrInvalidOAuthState        = errors.New("unknown or expired OAuth state")
	ErrInvalidAuthCode          = errors.New("invalid, used or expired authorization code")
	ErrProviderEmailNotVerified = errors.New("the provider has not verified this account's email address")
)

// ErrTooManyEmails is what a Store returns when a link of the same purpose was sent to the
// user too recently.
var ErrTooManyEmails = errors.New("a link was sent to this user too recently")

// ErrTooManyCodeAttempts is the kind of every TooManyCodeAttemptsError.
var ErrTooManyCodeAttempts = errors.New("too many wrong codes for this account: open the link from the email instead, or try again later")

// TooManyCodeAttemptsError refuses every email code of an account that reached its limit of
// failed codes, a correct one included, so that the answer never tells which
// guess was right.
type TooManyCodeAttemptsError struct {
	// RetryAfter is how long until the oldest failure in the window leaves it.
	RetryAfter time.Duration
}

func (limitError *TooManyCodeAttemptsError) Error() string { return ErrTooManyCodeAttempts.Error() }

func (limitError *TooManyCodeAttemptsError) Unwrap() error { return ErrTooManyCodeAttempts }

// CodeLimits bound how many wrong email codes can be tried.
type CodeLimits struct {
	// PerCode wrong attempts make a code unusable.
	PerCode int
	// PerAccount failed codes within Window, all purposes together, make every code of the
	// account refused until the oldest of them leaves the window.
	PerAccount int
	Window     time.Duration
}

// Purpose says what a one-time token sent by email is for.
type Purpose string

// The purposes of one-time tokens, as stored in auth.one_time_tokens.purpose.
const (
	PurposeEmailConfirmation Purpose = "email_confirmation"
	PurposePasswordRecovery  Purpose = "password_recovery"
	PurposeMagicLink         Purpose = "magic_link"
	PurposeEmailChange       Purpose = "email_change"
	PurposeInvite            Purpose = "invite"
	// PurposeReauthentication codes let a signed-in user prove it is them before a sensitive
	// change; they are sent without a link, and only work in the session that asked for them.
	PurposeReauthentication Purpose = "reauthentication"
)

// The addresses of a secure email change, as stored in auth.users.email_change_confirmed_by:
// both must confirm the change.
const (
	CurrentAddress = "current_address"
	NewAddress     = "new_address"
)

// Errors a Store returns when using a refresh token.
var (
	ErrRefreshTokenNotFound = errors.New("refresh token not found")
	// ErrRefreshTokenReused comes with the UsedRefreshToken so the caller can revoke its session.
	ErrRefreshTokenReused = errors.New("refresh token already used")
)

// User is an account holder as other services see them.
type User struct {
	ID string
	// Email is empty for an anonymous user.
	Email string
	// NewEmail is the address of a pending email change, or empty.
	NewEmail  string
	CreatedAt time.Time
	UpdatedAt time.Time
	// EmailConfirmedAt is the zero time while the user has not confirmed their address.
	EmailConfirmedAt time.Time
	// LastSignInAt is the zero time for a user who never opened a session.
	LastSignInAt time.Time
	// BannedUntil is the zero time for a user who is not banned.
	BannedUntil time.Time
	// DeletedAt is the zero time for a user who was not deleted softly.
	DeletedAt    time.Time
	UserMetadata Metadata
	AppMetadata  Metadata
	// IsAnonymous is true for a user who signed in anonymously and has not given an address yet.
	IsAnonymous bool
	// Factors are the user's second factors, oldest first.
	Factors []Factor
	// SessionEpoch changes whenever sessions of the user are ended together. A sign-in passes it on
	// in NewSession.
	SessionEpoch int64
}

// hasVerifiedFactor reports whether the user can reach aal2.
func (user User) hasVerifiedFactor() bool {
	for _, factor := range user.Factors {
		if factor.Status == FactorVerified {
			return true
		}
	}
	return false
}

// Authenticator assurance levels of a session.
const (
	AAL1 = "aal1"
	AAL2 = "aal2"
)

// Authentication methods, as the amr claim names them.
const (
	MethodPassword  = "password"
	MethodOTP       = "otp"
	MethodMagicLink = "magiclink"
	MethodOAuth     = "oauth"
	MethodAnonymous = "anonymous"
	MethodTOTP      = "totp"
	// MethodRecoveryCode is a recovery code used in place of a code of the second factor.
	MethodRecoveryCode = "recovery_code"
)

// AuthenticationMethod is one way the user proved who they are in a session, and when.
type AuthenticationMethod struct {
	Method    string
	Timestamp time.Time
}

// Session is what a session knows of how its user authenticated.
type Session struct {
	ID      string
	AAL     string
	Methods []AuthenticationMethod
}

// NewSession opens a session after a first authentication.
type NewSession struct {
	UserID string
	// SessionEpoch is the user's when the sign-in read them.
	SessionEpoch int64
	CreatedAt    time.Time
	Method       string
	// ReauthenticatedAt, when not zero, records a fresh proof with the session, as a password
	// recovery link gives: it lets the session change the password once.
	ReauthenticatedAt time.Time
}

// bannedAt reports whether the user is banned at now.
func (user User) bannedAt(now time.Time) bool {
	return now.Before(user.BannedUntil)
}

// StoredUser is a user together with the hash needed to check their password.
type StoredUser struct {
	User
	// PasswordHash is empty for a user who signs in only with email links.
	PasswordHash string
	// EmailChangeConfirmedBy is CurrentAddress or NewAddress once one of the two addresses has
	// confirmed a secure email change to NewEmail, and empty otherwise.
	EmailChangeConfirmedBy string
	// EndSessions is false when read. A change that sets it ends every session of the user in the
	// same transaction, and refuses the sign-ins under way.
	EndSessions bool
}

// NewUser holds what is needed to register a user. Email is already normalised.
type NewUser struct {
	// Email is empty for an anonymous user.
	Email string
	// PasswordHash is empty for a user who signs in only with email links.
	PasswordHash string
	CreatedAt    time.Time
	// EmailConfirmedAt is the zero time for a user who still has to confirm their address.
	EmailConfirmedAt time.Time
	UserMetadata     Metadata
	// Provider is how the user signs up: EmailProvider or an OAuth provider's name. It starts
	// the provider list of app_metadata.
	Provider string
	// IsAnonymous creates a user without address or password.
	IsAnonymous bool
}

// NewOneTimeToken is what the store keeps for a link sent by email: its hash, never the token itself.
type NewOneTimeToken struct {
	Hash []byte
	// CodeHash is the hash of the six-digit code sent in the same email as the link.
	CodeHash []byte
	UserID   string
	Purpose  Purpose
	// Email is the address the token was sent to; for an email_change token, the address it
	// confirms.
	Email     string
	CreatedAt time.Time
	ExpiresAt time.Time
}

// UsedOneTimeToken describes a one-time token that was just marked as used.
type UsedOneTimeToken struct {
	UserID string
	// Email is the address the token was sent to; for an email_change token, the address it
	// confirms.
	Email string
}

// NewRefreshToken is what the store keeps for a refresh token: its hash, never the token itself.
type NewRefreshToken struct {
	Hash      []byte
	SessionID string
	CreatedAt time.Time
	ExpiresAt time.Time
}

// OAuthFlow is an OAuth sign-in waiting for the provider's redirect.
type OAuthFlow struct {
	StateHash  []byte
	Provider   string
	RedirectTo string
	// CodeChallenge is the application's PKCE challenge.
	CodeChallenge string
	// ProviderCodeVerifier is our own PKCE verifier towards the provider.
	ProviderCodeVerifier string
	// Nonce is what the provider's OpenID Connect ID token must carry for this sign-in.
	Nonce     string
	CreatedAt time.Time
	ExpiresAt time.Time
}

// NewIdentity links a provider account to a user.
type NewIdentity struct {
	UserID         string
	Provider       string
	ProviderUserID string
	Email          string
	SignedInAt     time.Time
}

// NewAuthCode is what the store keeps for an authorization code: its hash, never the code itself.
type NewAuthCode struct {
	Hash          []byte
	UserID        string
	CodeChallenge string
	CreatedAt     time.Time
	ExpiresAt     time.Time
}

// UsedAuthCode describes an authorization code that was just marked as used.
type UsedAuthCode struct {
	UserID        string
	CodeChallenge string
}

// UserQuery selects a page of users, newest first. Softly deleted users are left out.
type UserQuery struct {
	// EmailContains keeps the users whose email holds this lowercase text; empty keeps all.
	EmailContains string
	// Anonymous keeps only anonymous users when true, only the others when false; nil keeps all.
	Anonymous *bool
	Limit     int
	Offset    int
}

// UsersPage is one page of users with the number of users the query matches in all.
type UsersPage struct {
	Users []User
	Total int
}

// UsedRefreshToken describes a refresh token that is being exchanged for its successor.
type UsedRefreshToken struct {
	Session        Session
	User           User
	ExpiresAt      time.Time
	SessionRevoked bool
}

// Store persists users, sessions and refresh tokens.
type Store interface {
	// CreateUser returns ErrEmailTaken when the email is already registered.
	CreateUser(ctx context.Context, newUser NewUser) (User, error)
	// FindUserByEmail returns ErrUserNotFound when no user has this email.
	FindUserByEmail(ctx context.Context, email string) (StoredUser, error)
	// FindUserByID returns ErrUserNotFound when no user has this ID, including when the ID is not
	// a valid one. Softly deleted users are found.
	FindUserByID(ctx context.Context, id string) (User, error)
	// UpdateUser reads the user, lets change modify it, and writes it back with updatedAt, all in
	// one transaction, so that concurrent updates cannot undo each other. change may set Email,
	// NewEmail, EmailChangeConfirmedBy, PasswordHash, EmailConfirmedAt, BannedUntil, DeletedAt,
	// both metadata and EndSessions; an error from it writes nothing and is returned as it is. UpdateUser returns
	// ErrUserNotFound, or ErrEmailTaken when the new email belongs to another user.
	UpdateUser(ctx context.Context, id string, change func(*StoredUser) error, updatedAt time.Time) (User, error)
	// RecordSignIn sets the user's last sign-in time, adds provider to the providers of
	// app_metadata unless it is empty, and returns the updated user.
	RecordSignIn(ctx context.Context, userID, provider string, signedInAt time.Time) (User, error)
	// DeleteIdentities unlinks every OAuth account of the user.
	DeleteIdentities(ctx context.Context, userID string) error
	// DeleteOneTimeTokens removes the user's unused one-time tokens of this purpose.
	DeleteOneTimeTokens(ctx context.Context, userID string, purpose Purpose) error
	// ListUsers returns the users the query selects, newest first, then by ID.
	ListUsers(ctx context.Context, query UserQuery) (UsersPage, error)
	// DeleteUser removes the user with their sessions and refresh tokens. It returns
	// ErrUserNotFound when no user has this ID, including when the ID is not a valid one.
	DeleteUser(ctx context.Context, id string) error
	// StartSession opens a session at aal1 and returns it. Like StartApplicationSession, it opens
	// none and returns ErrSessionRevoked when the user is gone or their sessions were ended together
	// since the sign-in read them.
	StartSession(ctx context.Context, session NewSession) (Session, error)
	// ElevateSession raises the session to aal2, adds method to its methods and records it as
	// the session's latest fresh proof. It returns ErrSessionNotFound for an unknown or revoked
	// session.
	ElevateSession(ctx context.Context, sessionID string, method AuthenticationMethod) (Session, error)
	// UseReauthentication atomically clears the fresh proof of the user's open session when it
	// was made at notBefore or later, so that a proof covers one change. Otherwise it gives
	// ErrReauthenticationNeeded and changes nothing.
	UseReauthentication(ctx context.Context, userID, sessionID string, notBefore time.Time) error
	// StartApplicationSession opens a session at aal1 with its first credential, in use at once.
	StartApplicationSession(ctx context.Context, session NewApplicationSession) error
	// FindCredential reads a credential with its session and user at a single moment, whatever
	// their state. It returns ErrUnknownSession for an unknown hash.
	FindCredential(ctx context.Context, hash []byte) (CheckedCredential, error)
	// ActivateCredential puts a waiting credential in use and replaces the others of its session;
	// one already in use stays so. Like ElevateCredential and ChangePassword, it returns
	// ErrApplicationSessionEnded or ErrCredentialReplaced and changes nothing once the session has
	// ended or the credential was replaced.
	ActivateCredential(ctx context.Context, credentialID string, at time.Time) error
	// RecordSessionUse sets the session's last use to at, unless it is later than notAfter.
	RecordSessionUse(ctx context.Context, sessionID string, at, notAfter time.Time) error
	// ElevateCredential adds an aal2 credential, waiting for its first use, with the method as its
	// fresh proof. It takes the place of one already waiting. It returns when the session ends.
	ElevateCredential(ctx context.Context, elevation CredentialElevation) (time.Time, error)
	// UseCredentialReauthentication is UseReauthentication for the fresh proof of a credential.
	UseCredentialReauthentication(ctx context.Context, userID, credentialID string, notBefore time.Time) error
	// ChangePassword writes the password, ends the user's other sessions and replaces the
	// credential, if any, in one transaction. It returns when the application's session ends, or
	// ErrUserNotFound.
	ChangePassword(ctx context.Context, change PasswordChange) (time.Time, error)
	SaveRefreshToken(ctx context.Context, token NewRefreshToken) error
	// UseRefreshToken exchanges the token for successor, in the same session, in one transaction:
	// either the token is used and successor is stored, or neither. successor's CreatedAt is the
	// time of use; its SessionID is ignored. issue runs before anything is written, while the
	// session is locked against another exchange and against a sign-out; an error from it writes
	// nothing and is returned as it is. issue must not call the store.
	//
	// UseRefreshToken returns ErrRefreshTokenNotFound for an unknown hash. For a token already
	// used, it ends the session and returns ErrRefreshTokenReused, without calling issue.
	UseRefreshToken(ctx context.Context, hash []byte, successor NewRefreshToken, issue func(UsedRefreshToken) error) error
	// RevokeSession ends the session; revoking an already revoked session is not an error.
	RevokeSession(ctx context.Context, sessionID string, revokedAt time.Time) error
	// RevokeOtherSessions ends every session of the user except keptSessionID, and refuses the
	// sign-ins under way, as RevokeAllSessions and ChangePassword do.
	RevokeOtherSessions(ctx context.Context, userID, keptSessionID string, revokedAt time.Time) error
	// RevokeAllSessions ends every session of the user.
	RevokeAllSessions(ctx context.Context, userID string, revokedAt time.Time) error
	// ReplacePasswordHash swaps currentHash for newHash, the same password hashed with newer
	// parameters. It does nothing when the stored hash is no longer currentHash, so that a
	// password changed meanwhile is never overwritten by the old one.
	ReplacePasswordHash(ctx context.Context, userID, currentHash, newHash string) error
	// SaveOneTimeToken stores the token and makes the user's earlier unused tokens of the same
	// purpose unusable. It saves nothing and returns ErrTooManyEmails when a token of that purpose
	// was created for the user after throttleSince.
	SaveOneTimeToken(ctx context.Context, token NewOneTimeToken, throttleSince time.Time) error
	// AddOneTimeToken stores a second token of the same request, of the same user and purpose,
	// next to the one SaveOneTimeToken just saved: it neither throttles nor replaces. The next
	// SaveOneTimeToken of that purpose replaces both.
	AddOneTimeToken(ctx context.Context, token NewOneTimeToken) error
	// UseOneTimeToken atomically marks an unused, unexpired token of this purpose as used and
	// returns its user's ID and address. Any other token gives ErrLinkUsed, ErrLinkExpired or,
	// when no token of this purpose has the hash, ErrUnknownLink; all three wrap ErrInvalidLink.
	UseOneTimeToken(ctx context.Context, hash []byte, purpose Purpose, usedAt time.Time) (UsedOneTimeToken, error)
	// UseOneTimeCode atomically marks the user's unused, unexpired token of this purpose as used
	// when codeHash matches its code and fewer than limits.PerCode wrong codes were tried, and
	// returns the token's address. Any other attempt counts as a wrong code, for the token and for
	// the account, and gives ErrInvalidLink. When the account already has limits.PerAccount failed
	// codes within limits.Window, it gives a *TooManyCodeAttemptsError instead, uses nothing and
	// counts nothing; failures older than the window are deleted.
	UseOneTimeCode(ctx context.Context, userID string, purpose Purpose, codeHash []byte, usedAt time.Time, limits CodeLimits) (string, error)
	SaveOAuthFlow(ctx context.Context, flow OAuthFlow) error
	// TakeOAuthFlow removes and returns the unexpired flow with this state hash, so a state works
	// once. Any other state gives ErrInvalidOAuthState.
	TakeOAuthFlow(ctx context.Context, stateHash []byte, now time.Time) (OAuthFlow, error)
	// SignInIdentity records a sign-in with the provider account and returns its user's ID, or
	// ErrUserNotFound when the account is linked to no user.
	SignInIdentity(ctx context.Context, provider, providerUserID string, signedInAt time.Time) (string, error)
	// LinkIdentity links the provider account to the user, unless it is already linked to a user.
	LinkIdentity(ctx context.Context, identity NewIdentity) error
	SaveAuthCode(ctx context.Context, code NewAuthCode) error
	// UseAuthCode atomically marks an unused, unexpired authorization code as used. Any other
	// code gives ErrInvalidAuthCode.
	UseAuthCode(ctx context.Context, hash []byte, usedAt time.Time) (UsedAuthCode, error)
	FactorStore
	RecoveryCodeStore
	// ReservePasswordAttempt counts a failed password sign-in for the normalized address before
	// the password is checked, so that concurrent attempts cannot pass the limit together; the
	// right password then clears the count. When the address already has limit.Maximum failures
	// within limit.Window, it gives an *AttemptLimitError of ErrTooManySignInAttempts instead and
	// counts nothing; failures older than the window are deleted.
	ReservePasswordAttempt(ctx context.Context, email string, at time.Time, limit FailureLimit) error
	// ClearPasswordFailures deletes the failed password sign-ins of the normalized address.
	ClearPasswordFailures(ctx context.Context, email string) error
}
