package account

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/baseveo/baseveo-auth/internal/totp"
)

// Second factors.
const (
	FactorTypeTOTP   = "totp"
	FactorUnverified = "unverified"
	FactorVerified   = "verified"
	// maximumFactors bounds the factors of a user, so that enrolment cannot grow a row without end.
	maximumFactors = 10
	// maximumFriendlyNameLength is counted in characters.
	maximumFriendlyNameLength = 100
	// challengeLifetime leaves time to open the authenticator app and type the code.
	challengeLifetime = 5 * time.Minute
	// maximumChallengeAttempts bounds the guesses on one challenge: with 3 codes accepted at a
	// time, 5 guesses have 15 chances in a million, and each new challenge needs a request.
	maximumChallengeAttempts = 5
	// defaultIssuer names the application in authenticator apps when neither the request nor
	// SITE_URL does.
	defaultIssuer = "Baseveo"
)

// factorFailureLimit bounds the wrong codes of one user across challenges and recovery codes:
// without it, opening new challenges would allow five more guesses each time.
var factorFailureLimit = FactorFailureLimit{Maximum: 10, Window: 15 * time.Minute}

// FactorFailureLimit bounds the wrong second factor and recovery codes of a user.
type FactorFailureLimit struct {
	// Maximum wrong codes within Window make every code of the user refused, a right one
	// included, until the oldest of them leaves the window.
	Maximum int
	Window  time.Duration
}

// ErrTooManyFactorAttempts is the kind of every TooManyFactorAttemptsError.
var ErrTooManyFactorAttempts = errors.New("too many wrong second factor codes for this account: try again later")

// TooManyFactorAttemptsError refuses every second factor and recovery code of a user who reached
// the limit of wrong codes, a right one included, so that the answer never tells which guess was
// right.
type TooManyFactorAttemptsError struct {
	// RetryAfter is how long until the oldest wrong code in the window leaves it.
	RetryAfter time.Duration
}

func (limitError *TooManyFactorAttemptsError) Error() string {
	return ErrTooManyFactorAttempts.Error()
}

func (limitError *TooManyFactorAttemptsError) Unwrap() error { return ErrTooManyFactorAttempts }

// Errors of second factors.
var (
	ErrMFADisabled         = errors.New("second factors need MFA_ENCRYPTION_KEY, which is not configured")
	ErrInsufficientAAL     = errors.New("this action needs a session verified with a second factor (aal2)")
	ErrAnonymousUser       = errors.New("an anonymous user must give an email address first")
	ErrFactorNotFound      = errors.New("factor not found")
	ErrFactorNameTaken     = errors.New("the user already has a factor with this friendly_name")
	ErrTooManyFactors      = errors.New("the user already has the maximum number of factors")
	ErrUnknownFactorType   = errors.New("factor_type must be totp")
	ErrInvalidFriendlyName = errors.New("friendly_name must be at most 100 characters")
	// ErrSessionNotFound is what a Store returns for a session that is unknown or revoked.
	ErrSessionNotFound = errors.New("session not found or signed out")
	// ErrMFAVerificationFailed is the kind of the precise refusals of a challenge below.
	ErrMFAVerificationFailed = errors.New("second factor verification failed")
)

// Precise refusals of a challenge. Only the holder of the session can see them, and the code is
// what is secret, so telling them apart reveals nothing an attacker could use.
var (
	ErrUnknownChallenge = &ReasonError{
		Kind: ErrMFAVerificationFailed, Reason: "unknown_challenge", Message: "unknown challenge for this factor and session",
	}
	ErrChallengeExpired = &ReasonError{
		Kind: ErrMFAVerificationFailed, Reason: "challenge_expired", Message: "the challenge has expired: create a new one",
	}
	ErrChallengeUsed = &ReasonError{
		Kind: ErrMFAVerificationFailed, Reason: "challenge_used", Message: "this challenge was already verified: create a new one",
	}
	ErrChallengeExhausted = &ReasonError{
		Kind: ErrMFAVerificationFailed, Reason: "too_many_attempts", Message: "too many wrong codes for this challenge: create a new one",
	}
	ErrWrongTOTPCode = &ReasonError{
		Kind: ErrMFAVerificationFailed, Reason: "invalid_code", Message: "wrong or already used code",
	}
)

// Factor is a second factor as its user and administrators see it. Its secret never leaves the
// service after enrolment.
type Factor struct {
	ID           string
	FriendlyName string
	Type         string
	Status       string
	CreatedAt    time.Time
	UpdatedAt    time.Time
}

// StoredFactor is a factor together with what verifying its codes needs.
type StoredFactor struct {
	Factor
	UserID string
	// SealedSecret is the TOTP secret encrypted with the MFA key, the factor ID as associated data.
	SealedSecret []byte
	// LastUsedStep is the TOTP step of the last code accepted, 0 before the first.
	LastUsedStep int64
}

// NewFactor is a factor to enrol. The service draws its ID, which the sealed secret is bound to.
type NewFactor struct {
	ID           string
	UserID       string
	FriendlyName string
	SealedSecret []byte
	CreatedAt    time.Time
}

// NewChallenge is a challenge to store.
type NewChallenge struct {
	FactorID  string
	SessionID string
	CreatedAt time.Time
	ExpiresAt time.Time
}

// Challenge is a stored challenge.
type Challenge struct {
	ID        string
	ExpiresAt time.Time
}

// ChallengeAttempt is a code presented for a challenge.
type ChallengeAttempt struct {
	UserID      string
	FactorID    string
	ChallengeID string
	// SessionID must be the session the challenge was created in.
	SessionID string
	At        time.Time
}

// CodeCheck tells whether a code is right for a factor, and the TOTP step it matched.
type CodeCheck func(factor StoredFactor) (step int64, matched bool, err error)

// FactorStore persists second factors and their challenges.
type FactorStore interface {
	// CreateFactor enrols a factor, unverified, after removing the user's other unverified factor.
	// It returns ErrFactorNameTaken when another factor of the user has this non-empty name, and
	// ErrTooManyFactors when the user already has maximum factors.
	CreateFactor(ctx context.Context, factor NewFactor, maximum int) (Factor, error)
	// FindFactor returns the user's factor, or ErrFactorNotFound, including for an invalid ID.
	FindFactor(ctx context.Context, userID, factorID string) (StoredFactor, error)
	// DeleteFactor removes the user's factor and its challenges, or returns ErrFactorNotFound.
	// Removing the user's last verified factor removes their recovery codes too.
	DeleteFactor(ctx context.Context, userID, factorID string) error
	// DeleteFactors removes every factor of the user, and their recovery codes.
	DeleteFactors(ctx context.Context, userID string) error
	// CreateChallenge stores a challenge and returns it.
	CreateChallenge(ctx context.Context, challenge NewChallenge) (Challenge, error)
	// VerifyChallenge locks the challenge and its factor and runs check. A match marks the
	// challenge used, the factor verified and its last used step, all at once, clears the user's
	// wrong codes, and returns the factor. Otherwise it counts a wrong attempt, for the challenge
	// and for the user, and returns ErrWrongTOTPCode. A challenge that is unknown, or of another
	// user, factor or session, gives ErrUnknownChallenge; one that is expired, used, or has had
	// maximumAttempts wrong codes gives ErrChallengeExpired, ErrChallengeUsed or
	// ErrChallengeExhausted. When the user already has limit.Maximum wrong codes within
	// limit.Window, it gives a *TooManyFactorAttemptsError instead and counts nothing.
	VerifyChallenge(ctx context.Context, attempt ChallengeAttempt, maximumAttempts int, limit FactorFailureLimit, check CodeCheck) (Factor, error)
}

// FactorKey encrypts TOTP secrets and digests recovery codes; encryption.Key implements it.
type FactorKey interface {
	Seal(random io.Reader, plaintext, associatedData []byte) ([]byte, error)
	Open(sealed, associatedData []byte) ([]byte, error)
	Digest(message []byte) []byte
}

// Caller is the signed-in user of a request, as their access token describes them.
type Caller struct {
	UserID    string
	SessionID string
	// AAL is the assurance level of the token: aal1, aal2, or empty for a token issued before
	// second factors existed, which counts as aal1.
	AAL string
}

// requireAAL2 refuses a sensitive action to a caller who has a verified factor but did not use it
// in this session: a stolen password alone must not remove the second factor, nor add one.
func requireAAL2(caller Caller, user User) error {
	if user.hasVerifiedFactor() && caller.AAL != AAL2 {
		return ErrInsufficientAAL
	}
	return nil
}

// Enrolment is a new factor with what the user needs to add it to their authenticator app,
// shown once.
type Enrolment struct {
	Factor Factor
	// Secret is the base32 secret, for typing by hand.
	Secret string
	// URI is the otpauth:// URI, and QRCode the same URI drawn as an SVG data URI.
	URI    string
	QRCode string
}

// EnrolRequest describes the factor to create.
type EnrolRequest struct {
	FactorType   string
	FriendlyName string
	// Issuer names the application in the authenticator app; empty uses SITE_URL's host.
	Issuer string
}

// MFAEnabled reports whether second factors are configured.
func (service *Service) MFAEnabled() bool {
	return service.dependencies.FactorKey != nil
}

// Enrol creates an unverified TOTP factor for the caller. The first right code for it verifies it.
func (service *Service) Enrol(ctx context.Context, caller Caller, request EnrolRequest) (Enrolment, error) {
	if !service.MFAEnabled() {
		return Enrolment{}, ErrMFADisabled
	}
	if request.FactorType != FactorTypeTOTP {
		return Enrolment{}, ErrUnknownFactorType
	}
	friendlyName := strings.TrimSpace(request.FriendlyName)
	if utf8.RuneCountInString(friendlyName) > maximumFriendlyNameLength {
		return Enrolment{}, ErrInvalidFriendlyName
	}
	user, err := service.findActiveUser(ctx, caller.UserID)
	if err != nil {
		return Enrolment{}, err
	}
	if user.IsAnonymous {
		return Enrolment{}, ErrAnonymousUser
	}
	if err := requireAAL2(caller, user); err != nil {
		return Enrolment{}, err
	}

	factorID, err := service.randomUUID()
	if err != nil {
		return Enrolment{}, fmt.Errorf("draw factor ID: %w", err)
	}
	secret, err := totp.NewSecret(service.dependencies.Random)
	if err != nil {
		return Enrolment{}, err
	}
	sealed, err := service.dependencies.FactorKey.Seal(service.dependencies.Random, secret, []byte(factorID))
	if err != nil {
		return Enrolment{}, fmt.Errorf("seal TOTP secret: %w", err)
	}
	factor, err := service.dependencies.Store.CreateFactor(ctx, NewFactor{
		ID: factorID, UserID: user.ID, FriendlyName: friendlyName, SealedSecret: sealed, CreatedAt: service.dependencies.Now(),
	}, maximumFactors)
	if errors.Is(err, ErrFactorNameTaken) || errors.Is(err, ErrTooManyFactors) {
		return Enrolment{}, err
	}
	if err != nil {
		return Enrolment{}, fmt.Errorf("create factor: %w", err)
	}

	uri := totp.URI(service.issuer(request.Issuer), user.Email, secret)
	qrCode, err := totp.QRCodeSVG(uri)
	if err != nil {
		return Enrolment{}, err
	}
	return Enrolment{Factor: factor, Secret: totp.EncodeSecret(secret), URI: uri, QRCode: qrCode}, nil
}

// issuer is the name authenticator apps show for the application.
func (service *Service) issuer(requested string) string {
	if issuer := strings.TrimSpace(requested); issuer != "" {
		return issuer
	}
	if service.dependencies.SiteURL != nil && service.dependencies.SiteURL.Hostname() != "" {
		return service.dependencies.SiteURL.Hostname()
	}
	return defaultIssuer
}

// Challenge opens a challenge for one of the caller's factors, to verify within challengeLifetime
// in the same session.
func (service *Service) Challenge(ctx context.Context, caller Caller, factorID string) (Challenge, error) {
	if !service.MFAEnabled() {
		return Challenge{}, ErrMFADisabled
	}
	if _, err := service.dependencies.Store.FindFactor(ctx, caller.UserID, factorID); err != nil {
		if errors.Is(err, ErrFactorNotFound) {
			return Challenge{}, err
		}
		return Challenge{}, fmt.Errorf("find factor: %w", err)
	}
	now := service.dependencies.Now()
	challenge, err := service.dependencies.Store.CreateChallenge(ctx, NewChallenge{
		FactorID: factorID, SessionID: caller.SessionID, CreatedAt: now, ExpiresAt: now.Add(challengeLifetime),
	})
	if err != nil {
		return Challenge{}, fmt.Errorf("create challenge: %w", err)
	}
	return challenge, nil
}

// VerifyFactor checks a code against a challenge. A right code verifies the factor if it was not
// yet, raises the caller's session to aal2 and returns new tokens for it: the access token the
// caller holds stays aal1 until it expires.
func (service *Service) VerifyFactor(ctx context.Context, caller Caller, factorID, challengeID, code string) (SignedIn, error) {
	if !service.MFAEnabled() {
		return SignedIn{}, ErrMFADisabled
	}
	now := service.dependencies.Now()
	_, err := service.dependencies.Store.VerifyChallenge(ctx, ChallengeAttempt{
		UserID: caller.UserID, FactorID: factorID, ChallengeID: challengeID, SessionID: caller.SessionID, At: now,
	}, maximumChallengeAttempts, factorFailureLimit, func(factor StoredFactor) (int64, bool, error) {
		secret, err := service.dependencies.FactorKey.Open(factor.SealedSecret, []byte(factor.ID))
		if err != nil {
			return 0, false, fmt.Errorf("open TOTP secret of factor %s: %w", factor.ID, err)
		}
		step, matched := totp.Match(secret, strings.TrimSpace(code), now, factor.LastUsedStep)
		return step, matched, nil
	})
	if errors.Is(err, ErrMFAVerificationFailed) || errors.Is(err, ErrTooManyFactorAttempts) {
		return SignedIn{}, err
	}
	if err != nil {
		return SignedIn{}, fmt.Errorf("verify challenge: %w", err)
	}

	session, err := service.dependencies.Store.ElevateSession(ctx, caller.SessionID, AuthenticationMethod{Method: MethodTOTP, Timestamp: now})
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
	return service.issueTokens(ctx, user, session, now)
}

// Unenrol removes one of the caller's factors. Removing the last verified one leaves the sessions
// open: the user is the one who asked, in an aal2 session.
func (service *Service) Unenrol(ctx context.Context, caller Caller, factorID string) error {
	if !service.MFAEnabled() {
		return ErrMFADisabled
	}
	user, err := service.findActiveUser(ctx, caller.UserID)
	if err != nil {
		return err
	}
	if err := requireAAL2(caller, user); err != nil {
		return err
	}
	return service.deleteFactor(ctx, user.ID, factorID)
}

// DeleteFactorAsAdmin removes a factor for a user who lost their device; the administrator
// checks who they are. It works without MFA_ENCRYPTION_KEY, so factors can be removed after the
// key is.
func (service *Service) DeleteFactorAsAdmin(ctx context.Context, userID, factorID string) error {
	if _, err := service.GetUser(ctx, userID); err != nil {
		return err
	}
	return service.deleteFactor(ctx, userID, factorID)
}

func (service *Service) deleteFactor(ctx context.Context, userID, factorID string) error {
	err := service.dependencies.Store.DeleteFactor(ctx, userID, factorID)
	if errors.Is(err, ErrFactorNotFound) {
		return err
	}
	if err != nil {
		return fmt.Errorf("delete factor: %w", err)
	}
	return nil
}

// randomUUID draws a version 4 UUID.
func (service *Service) randomUUID() (string, error) {
	value := make([]byte, 16)
	if _, err := io.ReadFull(service.dependencies.Random, value); err != nil {
		return "", err
	}
	value[6] = value[6]&0x0f | 0x40
	value[8] = value[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", value[0:4], value[4:6], value[6:8], value[8:10], value[10:16]), nil
}
