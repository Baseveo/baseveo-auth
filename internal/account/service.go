package account

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/url"
	"time"

	"github.com/baseveo/baseveo-auth/internal/accesstoken"
	"github.com/baseveo/baseveo-auth/internal/emailtemplate"
	"github.com/baseveo/baseveo-auth/internal/mailqueue"
)

// tokenBytes is the size of refresh and link tokens: 256 bits cannot be guessed.
const tokenBytes = 32

// PasswordHasher hashes passwords and checks them against stored hashes.
type PasswordHasher interface {
	Hash(password string) (string, error)
	Verify(password, encodedHash string) (bool, error)
	// NeedsRehash reports whether encodedHash was made with other parameters than Hash uses.
	NeedsRehash(encodedHash string) (bool, error)
}

// AccessTokenIssuer signs access tokens.
type AccessTokenIssuer interface {
	Issue(subject accesstoken.Subject) (accesstoken.Token, error)
	// IssueForRealtime signs claims, already checked, for the realtime service only.
	IssueForRealtime(claims accesstoken.Claims, expiresAt time.Time) (accesstoken.Token, error)
	IssueForFunction(claims accesstoken.Claims, expiresAt time.Time) (accesstoken.Token, error)
	// Claims gives the claims that a token would carry, without a signature.
	Claims(subject accesstoken.Subject, issuedAt, expiresAt time.Time) accesstoken.Claims
}

// Mailer accepts emails and delivers them later. Production uses a mailqueue.Queue.
type Mailer interface {
	// Admit returns mailqueue.ErrFull when no more emails are accepted for now.
	Admit(ctx context.Context) error
	Enqueue(ctx context.Context, email mailqueue.Email) error
}

// Dependencies are the collaborators of a Service.
type Dependencies struct {
	Store                Store
	PasswordHasher       PasswordHasher
	AccessTokens         AccessTokenIssuer
	RefreshTokenLifetime time.Duration
	// ApplicationSessionInactivity and ApplicationSessionLifetime limit the sessions of
	// server-rendered applications; zero means the default.
	ApplicationSessionInactivity time.Duration
	ApplicationSessionLifetime   time.Duration
	// Now is time.Now in production.
	Now func() time.Time
	// Random is crypto/rand.Reader in production; refresh tokens and link tokens are drawn from it.
	Random io.Reader
	// Mailer is nil when SMTP is not configured: the features that send email are then off.
	Mailer Mailer
	// SiteURL is the application page that email links open; required with a Mailer.
	SiteURL *url.URL
	// EmailTemplates give the subject and content of emails; nil means the built-in ones.
	EmailTemplates *emailtemplate.Set
	// EmailConfirmationRequired keeps users without a confirmed address from signing in.
	// It needs a Mailer.
	EmailConfirmationRequired bool
	// OAuthProviders are the sign-in providers by name; empty turns OAuth off. They need
	// SiteURL and PublicURL.
	OAuthProviders map[string]OAuthProvider
	// PublicURL is the gateway's public address, where providers send the browser back.
	PublicURL *url.URL
	// AdditionalRedirectURLs are web origins besides SiteURL's, and application addresses
	// (myapp://callback), that OAuth may redirect to. Email links may open the web origins.
	AdditionalRedirectURLs []*url.URL
	// FactorKey encrypts TOTP secrets; nil turns second factors off.
	FactorKey FactorKey
	// AnonymousSignInEnabled lets POST /anonymous create users without address or password.
	AnonymousSignInEnabled bool
	// SignUpDisabled keeps people from creating their own account, for applications open by
	// invitation only: sign-up is refused, and email codes and OAuth sign-in reach existing
	// accounts only. Invitations and the administration routes still create users. The zero
	// value leaves sign-up open.
	SignUpDisabled bool
	// PasswordMinLength is the fewest characters a password may have, from
	// LowestPasswordMinLength to HighestPasswordMinLength; 0 means DefaultPasswordMinLength.
	PasswordMinLength int
	// SecureEmailChangeDisabled lets the new address alone confirm an email change, with a
	// notice to the current one. By default both addresses must confirm it.
	SecureEmailChangeDisabled bool
}

// SignedIn is the result of a successful authentication.
type SignedIn struct {
	User                 User
	AccessToken          string
	AccessTokenIssuedAt  time.Time
	AccessTokenExpiresAt time.Time
	RefreshToken         string
	// ApplicationSession replaces the tokens when the server of an application signs the user in.
	ApplicationSession *ApplicationSession
}

// Service runs the account use cases.
type Service struct {
	dependencies Dependencies
	// application is set by ForApplication.
	application string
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
	if dependencies.EmailTemplates == nil {
		dependencies.EmailTemplates = emailtemplate.Default()
	}
	if dependencies.ApplicationSessionInactivity == 0 {
		dependencies.ApplicationSessionInactivity = DefaultApplicationSessionInactivity
	}
	if dependencies.ApplicationSessionLifetime == 0 {
		dependencies.ApplicationSessionLifetime = DefaultApplicationSessionLifetime
	}
	if dependencies.PasswordMinLength == 0 {
		dependencies.PasswordMinLength = DefaultPasswordMinLength
	}
	if dependencies.PasswordMinLength < LowestPasswordMinLength || dependencies.PasswordMinLength > HighestPasswordMinLength {
		return nil, fmt.Errorf("password minimum length %d is outside %d to %d", dependencies.PasswordMinLength, LowestPasswordMinLength, HighestPasswordMinLength)
	}
	return &Service{dependencies: dependencies, decoyPasswordHash: decoyPasswordHash}, nil
}

// SignUpResult is the outcome of a sign-up.
type SignUpResult struct {
	// Session is nil when the user must confirm their address before signing in.
	Session *SignedIn
}

// SignUp registers a user. It sends a confirmation link when email is configured, and signs
// the user in unless confirmation is required.
//
// When confirmation is required, an already registered address gives the same result as a new
// one, so that sign-up does not reveal which accounts exist. The owner of an unconfirmed account
// gets a fresh link; the owner of a confirmed one gets nothing.
//
// data becomes the user's user_metadata. redirectTo, when not empty, is the page the
// confirmation link opens instead of SITE_URL (see emailRedirect).
func (service *Service) SignUp(ctx context.Context, email, password string, data Metadata, redirectTo string) (SignUpResult, error) {
	if service.dependencies.SignUpDisabled {
		return SignUpResult{}, ErrSignUpDisabled
	}
	if err := data.checkSize("data", MaximumUserMetadataBytes); err != nil {
		return SignUpResult{}, err
	}
	page, err := service.emailRedirect(redirectTo)
	if err != nil {
		return SignUpResult{}, err
	}
	// Without a mandatory confirmation, sign-up does not depend on the mail server: a full queue
	// only costs the new user their confirmation email, which POST /resend sends later.
	admission := service.admitEmail(ctx)
	switch {
	case admission == nil, errors.Is(admission, ErrEmailDisabled):
	case errors.Is(admission, mailqueue.ErrFull) && !service.dependencies.EmailConfirmationRequired:
		slog.WarnContext(ctx, "sign-up without a confirmation email: too many emails are waiting")
	default:
		return SignUpResult{}, admission
	}
	user, err := service.registerUser(ctx, email, password, time.Time{}, data)
	if errors.Is(err, ErrEmailTaken) && service.dependencies.EmailConfirmationRequired {
		return SignUpResult{}, service.resendToExistingUser(ctx, email, page)
	}
	if err != nil {
		return SignUpResult{}, err
	}

	if admission == nil {
		if err := service.sendLink(ctx, user, PurposeEmailConfirmation, page); err != nil {
			return SignUpResult{}, err
		}
	}
	if service.dependencies.EmailConfirmationRequired {
		return SignUpResult{}, nil
	}

	signedIn, err := service.openSession(ctx, user, EmailProvider, MethodPassword)
	if err != nil {
		return SignUpResult{}, err
	}
	return SignUpResult{Session: &signedIn}, nil
}

// CreateUser registers a user without signing them in, for administrators. The address counts
// as confirmed: the administrator vouches for it, and no email is sent.
func (service *Service) CreateUser(ctx context.Context, email, password string) (User, error) {
	return service.registerUser(ctx, email, password, service.dependencies.Now(), nil)
}

func (service *Service) registerUser(ctx context.Context, email, password string, emailConfirmedAt time.Time, data Metadata) (User, error) {
	normalizedEmail, err := normalizeEmail(email)
	if err != nil {
		return User{}, err
	}
	if err := checkPasswordStrength(password, normalizedEmail, service.passwordMinLength()); err != nil {
		return User{}, err
	}

	passwordHash, err := service.dependencies.PasswordHasher.Hash(password)
	if err != nil {
		return User{}, fmt.Errorf("hash password: %w", err)
	}

	user, err := service.dependencies.Store.CreateUser(ctx, NewUser{
		Email:            normalizedEmail,
		PasswordHash:     passwordHash,
		CreatedAt:        service.dependencies.Now(),
		EmailConfirmedAt: emailConfirmedAt,
		UserMetadata:     data,
		Provider:         EmailProvider,
	})
	if err != nil {
		return User{}, fmt.Errorf("create user: %w", err)
	}
	return user, nil
}

// SignInWithPassword signs a user in. Unknown emails and wrong passwords both give ErrInvalidCredentials.
func (service *Service) SignInWithPassword(ctx context.Context, email, password string) (SignedIn, error) {
	normalizedEmail, err := normalizeEmail(email)
	if err != nil || len(password) > maximumPasswordBytes {
		return SignedIn{}, ErrInvalidCredentials
	}

	// Counted by address before the account is looked up, so that an unknown address is limited
	// the same way and the refusal reveals no account.
	err = service.dependencies.Store.ReservePasswordAttempt(ctx, normalizedEmail, service.dependencies.Now(), passwordFailureLimit)
	if errors.Is(err, ErrTooManySignInAttempts) {
		return SignedIn{}, err
	}
	if err != nil {
		return SignedIn{}, fmt.Errorf("reserve password attempt: %w", err)
	}

	storedUser, err := service.dependencies.Store.FindUserByEmail(ctx, normalizedEmail)
	if err != nil && !errors.Is(err, ErrUserNotFound) {
		return SignedIn{}, fmt.Errorf("find user: %w", err)
	}
	// An unknown email and an account without a password fail like a wrong password, and as slowly.
	if errors.Is(err, ErrUserNotFound) || storedUser.PasswordHash == "" {
		if _, verifyErr := service.dependencies.PasswordHasher.Verify(password, service.decoyPasswordHash); verifyErr != nil {
			return SignedIn{}, fmt.Errorf("verify decoy password: %w", verifyErr)
		}
		return SignedIn{}, ErrInvalidCredentials
	}

	matches, err := service.dependencies.PasswordHasher.Verify(password, storedUser.PasswordHash)
	if err != nil {
		return SignedIn{}, fmt.Errorf("verify password: %w", err)
	}
	if !matches {
		return SignedIn{}, ErrInvalidCredentials
	}
	if err := service.dependencies.Store.ClearPasswordFailures(ctx, normalizedEmail); err != nil {
		return SignedIn{}, fmt.Errorf("clear password failures: %w", err)
	}
	service.upgradePasswordHash(ctx, storedUser, password)
	// Checked only after the password, so that this answer reveals nothing to someone who does not know it.
	if service.dependencies.EmailConfirmationRequired && storedUser.EmailConfirmedAt.IsZero() {
		return SignedIn{}, ErrEmailNotConfirmed
	}
	return service.openSession(ctx, storedUser.User, EmailProvider, MethodPassword)
}

// upgradePasswordHash rehashes the password with the current parameters when its stored hash
// was made with older ones: the password is only known at sign-in, so this is the one chance to
// raise its cost. A failure is logged and does not block the sign-in, since the
// old hash still works and the next sign-in tries again.
func (service *Service) upgradePasswordHash(ctx context.Context, storedUser StoredUser, password string) {
	needed, err := service.dependencies.PasswordHasher.NeedsRehash(storedUser.PasswordHash)
	if err != nil {
		slog.ErrorContext(ctx, "check password hash parameters", "user_id", storedUser.ID, "error", err)
		return
	}
	if !needed {
		return
	}
	newHash, err := service.dependencies.PasswordHasher.Hash(password)
	if err != nil {
		slog.ErrorContext(ctx, "rehash password", "user_id", storedUser.ID, "error", err)
		return
	}
	if err := service.dependencies.Store.ReplacePasswordHash(ctx, storedUser.ID, storedUser.PasswordHash, newHash); err != nil {
		slog.ErrorContext(ctx, "store rehashed password", "user_id", storedUser.ID, "error", err)
	}
}

// Refresh exchanges a refresh token for new tokens in the same session. Each refresh token
// works once: presenting a used one revokes the whole session, since it was probably stolen.
func (service *Service) Refresh(ctx context.Context, refreshToken string) (SignedIn, error) {
	now := service.dependencies.Now()
	successor, stored, err := service.newRefreshToken(now)
	if err != nil {
		return SignedIn{}, err
	}

	// The access token is signed inside the exchange, so that a failure to sign it leaves the
	// client's refresh token usable.
	var signedIn SignedIn
	err = service.dependencies.Store.UseRefreshToken(ctx, hashToken(refreshToken), stored, func(used UsedRefreshToken) error {
		// A ban and a soft deletion are written just before they end the sessions: in between,
		// the session counts as ended already.
		if used.SessionRevoked || used.User.bannedAt(now) || !used.User.DeletedAt.IsZero() {
			return ErrSessionRevoked
		}
		if !now.Before(used.ExpiresAt) {
			return ErrRefreshTokenExpired
		}
		// The session keeps its level: a refreshed aal2 session stays aal2.
		var issueErr error
		signedIn, issueErr = service.signIn(used.User, used.Session, successor, now)
		return issueErr
	})
	switch {
	case errors.Is(err, ErrRefreshTokenReused):
		return SignedIn{}, ErrRefreshTokenReplayed
	case errors.Is(err, ErrRefreshTokenNotFound):
		return SignedIn{}, ErrUnknownRefreshToken
	case errors.Is(err, ErrInvalidRefreshToken):
		return SignedIn{}, err
	case err != nil:
		return SignedIn{}, fmt.Errorf("use refresh token: %w", err)
	}
	return signedIn, nil
}

// SignOutScope says which sessions a sign-out ends.
type SignOutScope string

// The scopes of POST /logout.
const (
	// SignOutLocal ends the session of the access token.
	SignOutLocal SignOutScope = "local"
	// SignOutGlobal ends every session of the user.
	SignOutGlobal SignOutScope = "global"
	// SignOutOthers ends every session of the user but the one of the access token.
	SignOutOthers SignOutScope = "others"
)

// SignOutScopes lists the scopes in the order error messages present them.
var SignOutScopes = []string{string(SignOutLocal), string(SignOutGlobal), string(SignOutOthers)}

// SignOut revokes the sessions scope names, so their refresh tokens stop working. Access tokens
// already issued stay valid until they expire.
func (service *Service) SignOut(ctx context.Context, userID, sessionID string, scope SignOutScope) error {
	now := service.dependencies.Now()
	var err error
	switch scope {
	case SignOutGlobal:
		err = service.dependencies.Store.RevokeAllSessions(ctx, userID, now)
	case SignOutOthers:
		err = service.dependencies.Store.RevokeOtherSessions(ctx, userID, sessionID, now)
	default:
		err = service.dependencies.Store.RevokeSession(ctx, sessionID, now)
	}
	if err != nil {
		return fmt.Errorf("revoke sessions: %w", err)
	}
	return nil
}

// CurrentUser returns the user an access token was issued to, or ErrUserNotFound once they are
// deleted, softly or not.
func (service *Service) CurrentUser(ctx context.Context, userID string) (User, error) {
	return service.findActiveUser(ctx, userID)
}

// findActiveUser returns the user unless they were deleted softly, which counts as not found.
func (service *Service) findActiveUser(ctx context.Context, userID string) (User, error) {
	user, err := service.findUser(ctx, userID)
	if err != nil {
		return User{}, err
	}
	if !user.DeletedAt.IsZero() {
		return User{}, ErrUserNotFound
	}
	return user, nil
}

// openSession signs the user in with provider, or with no provider to record when the caller
// already did, as OAuth does at the callback. method is how the user proved who they are, for
// the amr claim. A banned or deleted user gets no session. user must be as read before that proof
// was checked: when their sessions were ended together since, it gives ErrSessionRevoked.
func (service *Service) openSession(ctx context.Context, user User, provider, method string) (SignedIn, error) {
	return service.openSessionWithProof(ctx, user, provider, method, false)
}

// openSessionWithProof is openSession; with reauthenticated, the new session also holds a fresh
// proof, which lets it change the password or the address once within reauthenticationWindow.
func (service *Service) openSessionWithProof(ctx context.Context, user User, provider, method string, reauthenticated bool) (SignedIn, error) {
	now := service.dependencies.Now()
	if !user.DeletedAt.IsZero() {
		return SignedIn{}, ErrUserNotFound
	}
	if user.bannedAt(now) {
		return SignedIn{}, ErrUserBanned
	}
	signedInUser, err := service.dependencies.Store.RecordSignIn(ctx, user.ID, provider, now)
	if err != nil {
		return SignedIn{}, fmt.Errorf("record sign-in: %w", err)
	}
	newSession := NewSession{UserID: user.ID, SessionEpoch: user.SessionEpoch, CreatedAt: now, Method: method}
	if reauthenticated {
		newSession.ReauthenticatedAt = now
	}
	if service.application != "" {
		return service.startApplicationSession(ctx, signedInUser, newSession)
	}
	session, err := service.dependencies.Store.StartSession(ctx, newSession)
	if errors.Is(err, ErrSessionRevoked) {
		return SignedIn{}, err
	}
	if err != nil {
		return SignedIn{}, fmt.Errorf("start session: %w", err)
	}
	return service.issueTokens(ctx, signedInUser, session, now)
}

func (service *Service) issueTokens(ctx context.Context, user User, session Session, now time.Time) (SignedIn, error) {
	refreshToken, stored, err := service.newRefreshToken(now)
	if err != nil {
		return SignedIn{}, err
	}
	stored.SessionID = session.ID
	if err := service.dependencies.Store.SaveRefreshToken(ctx, stored); err != nil {
		return SignedIn{}, fmt.Errorf("save refresh token: %w", err)
	}
	return service.signIn(user, session, refreshToken, now)
}

// newRefreshToken draws a refresh token and gives what to store for it, without its session.
func (service *Service) newRefreshToken(now time.Time) (string, NewRefreshToken, error) {
	refreshToken, err := service.randomToken()
	if err != nil {
		return "", NewRefreshToken{}, fmt.Errorf("generate refresh token: %w", err)
	}
	return refreshToken, NewRefreshToken{
		Hash:      hashToken(refreshToken),
		CreatedAt: now,
		ExpiresAt: now.Add(service.dependencies.RefreshTokenLifetime),
	}, nil
}

// signIn signs an access token for the session and gives it to the user with refreshToken.
func (service *Service) signIn(user User, session Session, refreshToken string, now time.Time) (SignedIn, error) {
	accessToken, err := service.dependencies.AccessTokens.Issue(service.subject(user, session))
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

// subject describes the session's user for their claims.
func (service *Service) subject(user User, session Session) accesstoken.Subject {
	return accesstoken.Subject{
		UserID:       user.ID,
		Email:        user.Email,
		SessionID:    session.ID,
		UserMetadata: user.UserMetadata.orEmpty(),
		AppMetadata:  user.AppMetadata.orEmpty(),
		AAL:          session.AAL,
		Methods:      tokenMethods(session.Methods),
		IsAnonymous:  user.IsAnonymous,
	}
}

// tokenMethods lists the session's methods for the amr claim.
func tokenMethods(methods []AuthenticationMethod) []accesstoken.Method {
	listed := make([]accesstoken.Method, 0, len(methods))
	for _, method := range methods {
		listed = append(listed, accesstoken.Method{Method: method.Method, Timestamp: method.Timestamp.Unix()})
	}
	return listed
}

// randomToken draws 256 random bits, encoded for use in JSON and URLs.
func (service *Service) randomToken() (string, error) {
	randomBytes := make([]byte, tokenBytes)
	if _, err := io.ReadFull(service.dependencies.Random, randomBytes); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(randomBytes), nil
}

// hashToken uses SHA-256 rather than a slow hash: refresh and link tokens carry 256 random bits,
// so they cannot be guessed, and the hash only protects them if the database leaks.
func hashToken(token string) []byte {
	sum := sha256.Sum256([]byte(token))
	return sum[:]
}
