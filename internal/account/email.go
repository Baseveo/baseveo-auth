package account

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"log/slog"
	"math/big"
	"net/url"
	"time"

	"github.com/baseveo/baseveo-auth/internal/emailtemplate"
	"github.com/baseveo/baseveo-auth/internal/mail"
	"github.com/baseveo/baseveo-auth/internal/mailqueue"
)

const (
	emailConfirmationLifetime = 24 * time.Hour
	passwordRecoveryLifetime  = time.Hour
	magicLinkLifetime         = time.Hour
	emailChangeLifetime       = 24 * time.Hour
	invitationLifetime        = 24 * time.Hour
	// reauthenticationLifetime is how long a reauthentication code works.
	reauthenticationLifetime = reauthenticationWindow
	// noticeLifetime is how long an email without a link stays worth sending.
	noticeLifetime = 24 * time.Hour
	// minimumEmailInterval keeps anyone from flooding a mailbox by asking for links in a loop,
	// and bounds how fast codes can be guessed.
	minimumEmailInterval = time.Minute
	codeDigits           = 6
)

// codeLimits keep six-digit codes, few enough to guess, from being guessed: five wrong codes make
// a code unusable, and 20 failed codes over 24 hours lock out every code of the account, so that
// an attacker cannot keep guessing day after day.
var codeLimits = CodeLimits{PerCode: 5, PerAccount: 20, Window: 24 * time.Hour}

// codeValues is the number of distinct six-digit codes.
var codeValues = big.NewInt(1_000_000)

// linkTypes are the values of the type parameter in email links and in POST /verify.
var linkTypes = map[string]Purpose{
	"signup":       PurposeEmailConfirmation,
	"recovery":     PurposePasswordRecovery,
	"magiclink":    PurposeMagicLink,
	"email_change": PurposeEmailChange,
	"invite":       PurposeInvite,
}

// LinkTypeNames lists the keys of linkTypes in the order error messages present them.
var LinkTypeNames = []string{"signup", "recovery", "magiclink", "email_change", "invite"}

// linkTypeOf is the link type that stands for purpose.
func linkTypeOf(purpose Purpose) string {
	for linkType, linkPurpose := range linkTypes {
		if linkPurpose == purpose {
			return linkType
		}
	}
	return ""
}

// PurposeForLinkType returns the purpose a link type stands for, or false for an unknown type.
func PurposeForLinkType(linkType string) (Purpose, bool) {
	purpose, found := linkTypes[linkType]
	return purpose, found
}

// Verify uses the token of a link sent by email and signs its user in.
func (service *Service) Verify(ctx context.Context, purpose Purpose, token string) (SignedIn, error) {
	now := service.dependencies.Now()
	used, err := service.dependencies.Store.UseOneTimeToken(ctx, hashToken(token), purpose, now)
	if errors.Is(err, ErrInvalidLink) {
		// The store says why: unknown, used or expired.
		return SignedIn{}, err
	}
	if err != nil {
		return SignedIn{}, fmt.Errorf("use link token: %w", err)
	}
	return service.completeVerification(ctx, used, purpose, MethodMagicLink, now)
}

// VerifyCode uses the six-digit code of an email sent to this address and signs its user in.
// An unknown address gives the same error as a wrong code. For an email change, email is the
// account's current address, which the application knows, while the code went to the new one.
func (service *Service) VerifyCode(ctx context.Context, purpose Purpose, email, code string) (SignedIn, error) {
	normalizedEmail, err := normalizeEmail(email)
	if err != nil || len(code) != codeDigits {
		return SignedIn{}, ErrWrongCode
	}
	storedUser, err := service.dependencies.Store.FindUserByEmail(ctx, normalizedEmail)
	if errors.Is(err, ErrUserNotFound) {
		return SignedIn{}, ErrWrongCode
	}
	if err != nil {
		return SignedIn{}, fmt.Errorf("find user: %w", err)
	}

	now := service.dependencies.Now()
	address, err := service.dependencies.Store.UseOneTimeCode(ctx, storedUser.ID, purpose, hashToken(code), now, codeLimits)
	if errors.Is(err, ErrInvalidLink) {
		return SignedIn{}, ErrWrongCode
	}
	if errors.Is(err, ErrTooManyCodeAttempts) {
		return SignedIn{}, err
	}
	if err != nil {
		return SignedIn{}, fmt.Errorf("use code: %w", err)
	}
	return service.completeVerification(ctx, UsedOneTimeToken{UserID: storedUser.ID, Email: address}, purpose, MethodOTP, now)
}

// completeVerification confirms the address, since the link or code proves access to the
// mailbox, and opens a session. Only the link sent at the account's own sign-up keeps what the
// account had before (see claimAddress). An email change moves the account to the address the
// token was sent to, or, for a secure email change, to the new address once both addresses
// have confirmed it: the first of the two gives ErrOtherAddressMustConfirm and no session.
func (service *Service) completeVerification(ctx context.Context, used UsedOneTimeToken, purpose Purpose, method string, now time.Time) (SignedIn, error) {
	if purpose == PurposeEmailChange {
		otherAddressMustConfirm, converted := false, false
		user, err := service.dependencies.Store.UpdateUser(ctx, used.UserID, func(stored *StoredUser) error {
			otherAddressMustConfirm, converted = false, stored.IsAnonymous
			newEmail := used.Email
			if service.secureEmailChange(stored.User) {
				confirmedBy, err := emailChangeConfirmer(*stored, used.Email)
				if err != nil {
					return err
				}
				if stored.EmailChangeConfirmedBy == "" || stored.EmailChangeConfirmedBy == confirmedBy {
					stored.EmailChangeConfirmedBy = confirmedBy
					otherAddressMustConfirm = true
					return nil
				}
				newEmail = stored.NewEmail
			}
			stored.Email, stored.NewEmail, stored.EmailChangeConfirmedBy = newEmail, "", ""
			if stored.EmailConfirmedAt.IsZero() {
				stored.EmailConfirmedAt = now
			}
			// An anonymous user who confirms an address becomes a regular one.
			stored.IsAnonymous = false
			return nil
		}, now)
		switch {
		case errors.Is(err, ErrEmailTaken):
			return SignedIn{}, ErrEmailTaken
		case errors.Is(err, ErrInvalidLink):
			return SignedIn{}, err
		case err != nil:
			return SignedIn{}, fmt.Errorf("change email: %w", err)
		case otherAddressMustConfirm:
			return SignedIn{}, ErrOtherAddressMustConfirm
		}
		// An anonymous user who has just confirmed their first address may choose a password
		// without another proof.
		return service.openSessionWithProof(ctx, user, EmailProvider, method, converted)
	}

	user, err := service.findUser(ctx, used.UserID)
	if err != nil {
		return SignedIn{}, err
	}
	if !user.DeletedAt.IsZero() {
		return SignedIn{}, ErrUserNotFound
	}
	if err := service.claimAddress(ctx, user, purpose != PurposeEmailConfirmation, now); err != nil {
		return SignedIn{}, err
	}
	if user.EmailConfirmedAt.IsZero() {
		user.EmailConfirmedAt = now
	}
	// A recovery or invitation link is a fresh proof of the address: its session may set the
	// password without another one.
	return service.openSessionWithProof(ctx, user, EmailProvider, method, purpose == PurposePasswordRecovery || purpose == PurposeInvite)
}

// claimAddress records that the owner of the mailbox proved access to it.
//
// An unconfirmed account may have been created by someone else with this address and a password
// they know. With lockOutEarlierAccess, its password is removed and its sessions are ended first,
// so that only the mailbox owner keeps access.
func (service *Service) claimAddress(ctx context.Context, user User, lockOutEarlierAccess bool, now time.Time) error {
	if user.EmailConfirmedAt.IsZero() && lockOutEarlierAccess {
		if err := service.dependencies.Store.UpdatePassword(ctx, user.ID, "", now); err != nil {
			return fmt.Errorf("remove password of unconfirmed account: %w", err)
		}
		if err := service.dependencies.Store.RevokeAllSessions(ctx, user.ID, now); err != nil {
			return fmt.Errorf("revoke sessions of unconfirmed account: %w", err)
		}
	}
	if err := service.dependencies.Store.ConfirmEmail(ctx, user.ID, now); err != nil {
		return fmt.Errorf("confirm email: %w", err)
	}
	return nil
}

// RequestMagicLink emails a sign-in link and code. With createUser, an unknown address gets a
// new account without a password, with data as its user_metadata; without it, or when sign-up
// is disabled, an unknown address gets nothing. It returns nil either way, so that callers learn nothing about which
// accounts exist. redirectTo, when not empty, is the page the link opens instead of SITE_URL
// (see emailRedirect).
func (service *Service) RequestMagicLink(ctx context.Context, email string, createUser bool, data Metadata, redirectTo string) error {
	if service.dependencies.Mailer == nil {
		return ErrEmailDisabled
	}
	normalizedEmail, err := normalizeEmail(email)
	if err != nil {
		return err
	}
	if err := data.checkSize("data", MaximumUserMetadataBytes); err != nil {
		return err
	}
	page, err := service.emailRedirect(redirectTo)
	if err != nil {
		return err
	}
	if err := service.admitEmail(ctx); err != nil {
		return err
	}

	storedUser, err := service.dependencies.Store.FindUserByEmail(ctx, normalizedEmail)
	switch {
	case errors.Is(err, ErrUserNotFound) && (!createUser || service.dependencies.SignUpDisabled):
		return nil
	case errors.Is(err, ErrUserNotFound):
		user, err := service.createPasswordlessUser(ctx, NewUser{Email: normalizedEmail, UserMetadata: data, Provider: EmailProvider})
		if err != nil {
			return err
		}
		return service.sendLink(ctx, user, PurposeMagicLink, page)
	case err != nil:
		return fmt.Errorf("find user: %w", err)
	default:
		return service.sendLink(ctx, storedUser.User, PurposeMagicLink, page)
	}
}

// createPasswordlessUser registers newUser, whose Email is normalised, without a password. When
// a concurrent request registered the same address first, it returns that user.
func (service *Service) createPasswordlessUser(ctx context.Context, newUser NewUser) (User, error) {
	newUser.PasswordHash = ""
	newUser.CreatedAt = service.dependencies.Now()
	user, err := service.dependencies.Store.CreateUser(ctx, newUser)
	if errors.Is(err, ErrEmailTaken) {
		storedUser, findErr := service.dependencies.Store.FindUserByEmail(ctx, newUser.Email)
		if findErr != nil {
			return User{}, fmt.Errorf("find user registered concurrently: %w", findErr)
		}
		return storedUser.User, nil
	}
	if err != nil {
		return User{}, fmt.Errorf("create user: %w", err)
	}
	return user, nil
}

// ResendConfirmation sends a new confirmation link. It returns nil whether or not the address
// belongs to an unconfirmed account, so that callers learn nothing about which accounts exist.
// redirectTo, when not empty, is the page the link opens instead of SITE_URL.
func (service *Service) ResendConfirmation(ctx context.Context, email, redirectTo string) error {
	if service.dependencies.Mailer == nil {
		return ErrEmailDisabled
	}
	if _, err := normalizeEmail(email); err != nil {
		return err
	}
	page, err := service.emailRedirect(redirectTo)
	if err != nil {
		return err
	}
	if err := service.admitEmail(ctx); err != nil {
		return err
	}
	return service.resendToExistingUser(ctx, email, page)
}

// RequestPasswordRecovery sends a link that signs the user in so they can choose a new password.
// It returns nil whether or not the address belongs to an account. redirectTo, when not empty,
// is the page the link opens instead of SITE_URL.
func (service *Service) RequestPasswordRecovery(ctx context.Context, email, redirectTo string) error {
	if service.dependencies.Mailer == nil {
		return ErrEmailDisabled
	}
	normalizedEmail, err := normalizeEmail(email)
	if err != nil {
		return err
	}
	page, err := service.emailRedirect(redirectTo)
	if err != nil {
		return err
	}
	if err := service.admitEmail(ctx); err != nil {
		return err
	}

	storedUser, err := service.dependencies.Store.FindUserByEmail(ctx, normalizedEmail)
	if errors.Is(err, ErrUserNotFound) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("find user: %w", err)
	}
	return service.sendLink(ctx, storedUser.User, PurposePasswordRecovery, page)
}

// ChangePassword sets a new password for a signed-in user, ends their other sessions and cancels
// a pending email change: after a stolen account, this is what locks the thief out.
func (service *Service) ChangePassword(ctx context.Context, userID, sessionID, newPassword string) (User, error) {
	if _, err := service.changePassword(ctx, Caller{UserID: userID, SessionID: sessionID}, newPassword, true); err != nil {
		return User{}, err
	}
	return service.findUser(ctx, userID)
}

// changePassword also gives the new credential of an application's session.
func (service *Service) changePassword(ctx context.Context, caller Caller, newPassword string, cancelEmailChange bool) (*ApplicationSession, error) {
	current, err := service.findActiveUser(ctx, caller.UserID)
	if err != nil {
		return nil, err
	}
	if err := checkPasswordStrength(newPassword, current.Email, service.passwordMinLength()); err != nil {
		return nil, err
	}
	passwordHash, err := service.dependencies.PasswordHasher.Hash(newPassword)
	if err != nil {
		return nil, fmt.Errorf("hash password: %w", err)
	}

	now := service.dependencies.Now()
	change := PasswordChange{UserID: caller.UserID, PasswordHash: passwordHash, SessionID: caller.SessionID, ChangedAt: now}
	var credential string
	if caller.CredentialID != "" {
		change.CredentialID = caller.CredentialID
		if credential, change.NewCredentialHash, err = service.newCredential(); err != nil {
			return nil, err
		}
	}
	expiresAt, err := service.dependencies.Store.ChangePassword(ctx, change)
	if err != nil {
		return nil, fmt.Errorf("change password: %w", err)
	}
	if cancelEmailChange && current.NewEmail != "" {
		if err := service.cancelEmailChange(ctx, caller.UserID, now); err != nil {
			return nil, err
		}
	}
	if caller.CredentialID == "" {
		return nil, nil
	}
	return &ApplicationSession{Credential: credential, ExpiresAt: expiresAt}, nil
}

// cancelEmailChange makes the pending email change link unusable and forgets its address.
func (service *Service) cancelEmailChange(ctx context.Context, userID string, now time.Time) error {
	if err := service.dependencies.Store.DeleteOneTimeTokens(ctx, userID, PurposeEmailChange); err != nil {
		return fmt.Errorf("delete email change links: %w", err)
	}
	_, err := service.dependencies.Store.UpdateUser(ctx, userID, func(stored *StoredUser) error {
		stored.NewEmail, stored.EmailChangeConfirmedBy = "", ""
		return nil
	}, now)
	if err != nil {
		return fmt.Errorf("forget pending email: %w", err)
	}
	return nil
}

// resendToExistingUser sends a confirmation link that opens page if the address belongs to an
// unconfirmed account, and does nothing otherwise.
func (service *Service) resendToExistingUser(ctx context.Context, email string, page *url.URL) error {
	normalizedEmail, err := normalizeEmail(email)
	if err != nil {
		return err
	}
	storedUser, err := service.dependencies.Store.FindUserByEmail(ctx, normalizedEmail)
	if errors.Is(err, ErrUserNotFound) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("find user: %w", err)
	}
	if !storedUser.EmailConfirmedAt.IsZero() {
		return nil
	}
	return service.sendLink(ctx, storedUser.User, PurposeEmailConfirmation, page)
}

// sendLink stores a new one-time token and code for the user and emails them both; the link
// opens page, or SITE_URL when page is nil.
// A link sent less than a minute ago means no new email; the caller still reports success, so
// that the answer does not depend on what was asked before.
func (service *Service) sendLink(ctx context.Context, user User, purpose Purpose, page *url.URL) error {
	issued, err := service.issueLink(ctx, user.ID, purpose, "", true)
	if errors.Is(err, ErrTooManyEmails) {
		return nil
	}
	if err != nil {
		return err
	}
	data := emailtemplate.Data{Email: user.Email, Link: service.linkURL(purpose, issued.Token, page), Code: issued.Code}
	if err := service.sendEmail(ctx, emailKind(purpose), issued, user.Email, data); err != nil {
		return fmt.Errorf("send link: %w", err)
	}
	return nil
}

// issuedLink is a one-time token and its code, as the email carries them, with what ties the
// email to the stored token.
type issuedLink struct {
	Token     string
	Code      string
	UserID    string
	Hash      []byte
	ExpiresAt time.Time
}

// issueLink stores a new one-time token and code for the user. address is the address an
// email_change token confirms. With throttled, a token of the same purpose created less than a
// minute ago gives ErrTooManyEmails; administrators generating links are not throttled.
func (service *Service) issueLink(ctx context.Context, userID string, purpose Purpose, address string, throttled bool) (issuedLink, error) {
	return service.issueBoundLink(ctx, userID, purpose, address, "", throttled)
}

// issueBoundLink is issueLink with a code that only matches together with codeBinding (see
// boundCodeHash); an empty codeBinding gives a code that matches alone.
func (service *Service) issueBoundLink(ctx context.Context, userID string, purpose Purpose, address, codeBinding string, throttled bool) (issuedLink, error) {
	issued, token, err := service.drawLink(userID, purpose, address, codeBinding)
	if err != nil {
		return issuedLink{}, err
	}
	// A token is never created after now, so throttling from now throttles nothing.
	throttleSince := token.CreatedAt
	if throttled {
		throttleSince = token.CreatedAt.Add(-minimumEmailInterval)
	}
	err = service.dependencies.Store.SaveOneTimeToken(ctx, token, throttleSince)
	if errors.Is(err, ErrTooManyEmails) {
		return issuedLink{}, ErrTooManyEmails
	}
	if err != nil {
		return issuedLink{}, fmt.Errorf("save link token: %w", err)
	}
	return issued, nil
}

// drawLink draws a one-time token and code for the user, and what the store keeps of them.
func (service *Service) drawLink(userID string, purpose Purpose, address, codeBinding string) (issuedLink, NewOneTimeToken, error) {
	token, err := service.randomToken()
	if err != nil {
		return issuedLink{}, NewOneTimeToken{}, fmt.Errorf("generate link token: %w", err)
	}
	code, err := service.randomCode()
	if err != nil {
		return issuedLink{}, NewOneTimeToken{}, fmt.Errorf("generate code: %w", err)
	}
	now := service.dependencies.Now()
	hash, expiresAt := hashToken(token), now.Add(linkLifetime(purpose))
	return issuedLink{Token: token, Code: code, UserID: userID, Hash: hash, ExpiresAt: expiresAt}, NewOneTimeToken{
		Hash:      hash,
		CodeHash:  boundCodeHash(codeBinding, code),
		UserID:    userID,
		Purpose:   purpose,
		Email:     address,
		CreatedAt: now,
		ExpiresAt: expiresAt,
	}, nil
}

// boundCodeHash hashes code together with binding, so that the stored code only matches when
// the same binding comes with it: a reauthentication code is bound to the session that asked
// for it. An empty binding hashes the code alone.
func boundCodeHash(binding, code string) []byte {
	if binding == "" {
		return hashToken(code)
	}
	return hashToken(binding + "/" + code)
}

// randomCode draws a uniform six-digit code, leading zeros included.
func (service *Service) randomCode() (string, error) {
	value, err := rand.Int(service.dependencies.Random, codeValues)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("%0*d", codeDigits, value), nil
}

func linkLifetime(purpose Purpose) time.Duration {
	switch purpose {
	case PurposePasswordRecovery:
		return passwordRecoveryLifetime
	case PurposeMagicLink:
		return magicLinkLifetime
	case PurposeEmailChange:
		return emailChangeLifetime
	case PurposeInvite:
		return invitationLifetime
	case PurposeReauthentication:
		return reauthenticationLifetime
	default:
		return emailConfirmationLifetime
	}
}

// emailRedirect checks the redirect_to of a request that sends or generates an email link, and
// returns the page the link opens instead of SITE_URL; nil, when redirectTo is empty, keeps
// SITE_URL. It must match SITE_URL or an additional redirect URL, as for OAuth, since the link
// hands its token to that page.
//
// Unlike OAuth, it must be a web address: an application scheme (myapp://) is refused. Any
// application can claim a scheme, and a link token, unlike an OAuth code, has no PKCE verifier to
// keep it useless to the wrong one. A mobile application uses a universal link or an app link
// instead, an https address that the operating system gives only to the application that proves
// it owns the domain.
//
// It is checked before anything else, so that the answer does not depend on which accounts exist.
func (service *Service) emailRedirect(redirectTo string) (*url.URL, error) {
	if redirectTo == "" {
		return nil, nil
	}
	target, err := url.Parse(redirectTo)
	if err != nil || target.User != nil || target.Opaque != "" || target.Host == "" {
		return nil, ErrRedirectNotAllowed
	}
	if target.Scheme != "http" && target.Scheme != "https" {
		return nil, ErrEmailRedirectNotWeb
	}
	if !service.redirectAllowed(target) {
		return nil, ErrRedirectNotAllowed
	}
	return target, nil
}

// linkURL is the application page that verifies a token of this purpose: page, or SITE_URL
// when page is nil. The page keeps its own query parameters, apart from type and token.
func (service *Service) linkURL(purpose Purpose, token string, page *url.URL) string {
	if page == nil {
		page = service.dependencies.SiteURL
	}
	link := *page
	query := link.Query()
	query.Set("type", linkTypeOf(purpose))
	query.Set("token", token)
	link.RawQuery = query.Encode()
	return link.String()
}

// emailKind is the email that carries a link of this purpose.
func emailKind(purpose Purpose) emailtemplate.Kind {
	switch purpose {
	case PurposePasswordRecovery:
		return emailtemplate.Recovery
	case PurposeEmailChange:
		return emailtemplate.EmailChange
	case PurposeInvite:
		return emailtemplate.Invite
	case PurposeMagicLink:
		return emailtemplate.MagicLink
	default:
		return emailtemplate.Confirmation
	}
}

// admitEmail tells whether an email can be accepted. A request that may send one calls it before
// it reads or changes anything about an account: the answer is then the same for every address,
// and a refused request has not replaced an earlier link.
func (service *Service) admitEmail(ctx context.Context) error {
	if service.dependencies.Mailer == nil {
		return ErrEmailDisabled
	}
	if err := service.dependencies.Mailer.Admit(ctx); err != nil {
		return fmt.Errorf("accept an email: %w", err)
	}
	return nil
}

// sendEmail renders the email of this kind and hands it to the mailer, which only delivers it
// while the token of issued works. Templates are checked at
// startup, so rendering does not fail in practice; if it does, the failure is logged like a
// delivery failure and not returned, so that the response stays the same whether or not an email
// was due, as it does when delivery fails.
func (service *Service) sendEmail(ctx context.Context, kind emailtemplate.Kind, issued issuedLink, recipient string, data emailtemplate.Data) error {
	if service.dependencies.SiteURL != nil {
		data.SiteURL = service.dependencies.SiteURL.String()
	}
	email, err := service.dependencies.EmailTemplates.Render(kind, data)
	if err != nil {
		slog.ErrorContext(ctx, "email not sent", "kind", kind, "error", err)
		return nil
	}
	return service.dependencies.Mailer.Enqueue(ctx, mailqueue.Email{
		UserID: issued.UserID, TokenHash: issued.Hash, Kind: string(kind), ExpiresAt: issued.ExpiresAt,
		Message: mail.Message{To: recipient, Subject: email.Subject, Body: email.Text, HTML: email.HTML},
	})
}
