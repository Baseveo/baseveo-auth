package account

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"math/big"
	"time"

	"github.com/baseveo/baseveo-auth/internal/mail"
)

const (
	emailConfirmationLifetime = 24 * time.Hour
	passwordRecoveryLifetime  = time.Hour
	magicLinkLifetime         = time.Hour
	emailChangeLifetime       = 24 * time.Hour
	invitationLifetime        = 24 * time.Hour
	// minimumEmailInterval keeps anyone from flooding a mailbox by asking for links in a loop,
	// and bounds how fast codes can be guessed.
	minimumEmailInterval = time.Minute
	// maximumCodeAttempts wrong codes make a code unusable: six digits are few enough to guess.
	maximumCodeAttempts = 5
	codeDigits          = 6
)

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
	address, err := service.dependencies.Store.UseOneTimeCode(ctx, storedUser.ID, purpose, hashToken(code), now, maximumCodeAttempts)
	if errors.Is(err, ErrInvalidLink) {
		return SignedIn{}, ErrWrongCode
	}
	if err != nil {
		return SignedIn{}, fmt.Errorf("use code: %w", err)
	}
	return service.completeVerification(ctx, UsedOneTimeToken{UserID: storedUser.ID, Email: address}, purpose, MethodOTP, now)
}

// completeVerification confirms the address, since the link or code proves access to the
// mailbox, and opens a session. Only the link sent at the account's own sign-up keeps what the
// account had before (see claimAddress). An email change moves the account to the address the
// token was sent to.
func (service *Service) completeVerification(ctx context.Context, used UsedOneTimeToken, purpose Purpose, method string, now time.Time) (SignedIn, error) {
	if purpose == PurposeEmailChange {
		user, err := service.dependencies.Store.UpdateUser(ctx, used.UserID, func(stored *StoredUser) error {
			stored.Email, stored.NewEmail = used.Email, ""
			if stored.EmailConfirmedAt.IsZero() {
				stored.EmailConfirmedAt = now
			}
			// An anonymous user who confirms an address becomes a regular one (decision 0023).
			stored.IsAnonymous = false
			return nil
		}, now)
		if errors.Is(err, ErrEmailTaken) {
			return SignedIn{}, ErrEmailTaken
		}
		if err != nil {
			return SignedIn{}, fmt.Errorf("change email: %w", err)
		}
		return service.openSession(ctx, user, EmailProvider, method)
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
	return service.openSession(ctx, user, EmailProvider, method)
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
// new account without a password, with data as its user_metadata; without it, an unknown
// address gets nothing. It returns nil either way, so that callers learn nothing about which
// accounts exist.
func (service *Service) RequestMagicLink(ctx context.Context, email string, createUser bool, data Metadata) error {
	if service.dependencies.Mailer == nil {
		return ErrEmailDisabled
	}
	normalizedEmail, err := normalizeEmail(email)
	if err != nil {
		return err
	}
	if err := data.checkSize("data"); err != nil {
		return err
	}

	storedUser, err := service.dependencies.Store.FindUserByEmail(ctx, normalizedEmail)
	switch {
	case errors.Is(err, ErrUserNotFound) && !createUser:
		return nil
	case errors.Is(err, ErrUserNotFound):
		user, err := service.createPasswordlessUser(ctx, NewUser{Email: normalizedEmail, UserMetadata: data, Provider: EmailProvider})
		if err != nil {
			return err
		}
		return service.sendLink(ctx, user, PurposeMagicLink)
	case err != nil:
		return fmt.Errorf("find user: %w", err)
	default:
		return service.sendLink(ctx, storedUser.User, PurposeMagicLink)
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
func (service *Service) ResendConfirmation(ctx context.Context, email string) error {
	if service.dependencies.Mailer == nil {
		return ErrEmailDisabled
	}
	if _, err := normalizeEmail(email); err != nil {
		return err
	}
	return service.resendToExistingUser(ctx, email)
}

// RequestPasswordRecovery sends a link that signs the user in so they can choose a new password.
// It returns nil whether or not the address belongs to an account.
func (service *Service) RequestPasswordRecovery(ctx context.Context, email string) error {
	if service.dependencies.Mailer == nil {
		return ErrEmailDisabled
	}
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
	return service.sendLink(ctx, storedUser.User, PurposePasswordRecovery)
}

// ChangePassword sets a new password for a signed-in user, ends their other sessions and cancels
// a pending email change: after a stolen account, this is what locks the thief out.
func (service *Service) ChangePassword(ctx context.Context, userID, sessionID, newPassword string) (User, error) {
	if err := service.changePassword(ctx, userID, sessionID, newPassword, true); err != nil {
		return User{}, err
	}
	return service.findUser(ctx, userID)
}

func (service *Service) changePassword(ctx context.Context, userID, sessionID, newPassword string, cancelEmailChange bool) error {
	current, err := service.findActiveUser(ctx, userID)
	if err != nil {
		return err
	}
	if err := checkPasswordStrength(newPassword, current.Email); err != nil {
		return err
	}
	passwordHash, err := service.dependencies.PasswordHasher.Hash(newPassword)
	if err != nil {
		return fmt.Errorf("hash password: %w", err)
	}

	now := service.dependencies.Now()
	if err := service.dependencies.Store.UpdatePassword(ctx, userID, passwordHash, now); err != nil {
		return fmt.Errorf("update password: %w", err)
	}
	if err := service.dependencies.Store.RevokeOtherSessions(ctx, userID, sessionID, now); err != nil {
		return fmt.Errorf("revoke other sessions: %w", err)
	}
	if cancelEmailChange && current.NewEmail != "" {
		if err := service.cancelEmailChange(ctx, userID, now); err != nil {
			return err
		}
	}
	return nil
}

// cancelEmailChange makes the pending email change link unusable and forgets its address.
func (service *Service) cancelEmailChange(ctx context.Context, userID string, now time.Time) error {
	if err := service.dependencies.Store.DeleteOneTimeTokens(ctx, userID, PurposeEmailChange); err != nil {
		return fmt.Errorf("delete email change links: %w", err)
	}
	_, err := service.dependencies.Store.UpdateUser(ctx, userID, func(stored *StoredUser) error {
		stored.NewEmail = ""
		return nil
	}, now)
	if err != nil {
		return fmt.Errorf("forget pending email: %w", err)
	}
	return nil
}

// resendToExistingUser sends a confirmation link if the address belongs to an unconfirmed account,
// and does nothing otherwise.
func (service *Service) resendToExistingUser(ctx context.Context, email string) error {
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
	return service.sendLink(ctx, storedUser.User, PurposeEmailConfirmation)
}

// sendLink stores a new one-time token and code for the user and emails them both.
// A link sent less than a minute ago means no new email; the caller still reports success, so
// that the answer does not depend on what was asked before.
func (service *Service) sendLink(ctx context.Context, user User, purpose Purpose) error {
	issued, err := service.issueLink(ctx, user.ID, purpose, "", true)
	if errors.Is(err, ErrTooManyEmails) {
		return nil
	}
	if err != nil {
		return err
	}
	if err := service.dependencies.Mailer.Send(ctx, service.linkEmail(user.Email, purpose, issued)); err != nil {
		return fmt.Errorf("send link: %w", err)
	}
	return nil
}

// issuedLink is a one-time token and its code, as the email carries them.
type issuedLink struct {
	Token string
	Code  string
}

// issueLink stores a new one-time token and code for the user. address is the address an
// email_change token confirms. With throttled, a token of the same purpose created less than a
// minute ago gives ErrTooManyEmails; administrators generating links are not throttled.
func (service *Service) issueLink(ctx context.Context, userID string, purpose Purpose, address string, throttled bool) (issuedLink, error) {
	token, err := service.randomToken()
	if err != nil {
		return issuedLink{}, fmt.Errorf("generate link token: %w", err)
	}
	code, err := service.randomCode()
	if err != nil {
		return issuedLink{}, fmt.Errorf("generate code: %w", err)
	}

	now := service.dependencies.Now()
	// A token is never created after now, so throttling from now throttles nothing.
	throttleSince := now
	if throttled {
		throttleSince = now.Add(-minimumEmailInterval)
	}
	err = service.dependencies.Store.SaveOneTimeToken(ctx, NewOneTimeToken{
		Hash:      hashToken(token),
		CodeHash:  hashToken(code),
		UserID:    userID,
		Purpose:   purpose,
		Email:     address,
		CreatedAt: now,
		ExpiresAt: now.Add(linkLifetime(purpose)),
	}, throttleSince)
	if errors.Is(err, ErrTooManyEmails) {
		return issuedLink{}, ErrTooManyEmails
	}
	if err != nil {
		return issuedLink{}, fmt.Errorf("save link token: %w", err)
	}
	return issuedLink{Token: token, Code: code}, nil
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
	default:
		return emailConfirmationLifetime
	}
}

// linkURL is the application page that verifies a token of this purpose.
func (service *Service) linkURL(purpose Purpose, token string) string {
	link := *service.dependencies.SiteURL
	query := link.Query()
	query.Set("type", linkTypeOf(purpose))
	query.Set("token", token)
	link.RawQuery = query.Encode()
	return link.String()
}

func (service *Service) linkEmail(recipient string, purpose Purpose, issued issuedLink) mail.Message {
	linkAndCode := service.linkURL(purpose, issued.Token) + "\n\nOr enter this code: " + issued.Code + "\n\n"

	switch purpose {
	case PurposePasswordRecovery:
		return mail.Message{
			To:      recipient,
			Subject: "Reset your password",
			Body: "Someone asked to reset the password of your account. To choose a new password, open this link:\n\n" +
				linkAndCode + "The link and the code work once and expire in 1 hour. " +
				"If you did not ask for it, ignore this email: your password stays the same.\n",
		}
	case PurposeEmailChange:
		return mail.Message{
			To:      recipient,
			Subject: "Confirm your new email address",
			Body: "To make this address the one of your account, open this link:\n\n" +
				linkAndCode + "The link and the code work once and expire in 24 hours. " +
				"If you did not ask for this change, ignore this email.\n",
		}
	case PurposeInvite:
		return mail.Message{
			To:      recipient,
			Subject: "You are invited",
			Body: "You were invited to create an account. To accept, open this link:\n\n" +
				linkAndCode + "The link and the code work once and expire in 24 hours. " +
				"If you do not want an account, ignore this email.\n",
		}
	case PurposeMagicLink:
		return mail.Message{
			To:      recipient,
			Subject: "Your sign-in link",
			Body: "To sign in, open this link:\n\n" +
				linkAndCode + "The link and the code work once and expire in 1 hour. " +
				"If you did not ask to sign in, ignore this email.\n",
		}
	default:
		return mail.Message{
			To:      recipient,
			Subject: "Confirm your email address",
			Body: "To confirm your email address, open this link:\n\n" +
				linkAndCode + "The link and the code work once and expire in 24 hours. " +
				"If you did not create an account, ignore this email.\n",
		}
	}
}
