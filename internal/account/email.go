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
	"signup":    PurposeEmailConfirmation,
	"recovery":  PurposePasswordRecovery,
	"magiclink": PurposeMagicLink,
}

// linkTypeNames lists the keys of linkTypes in the order error messages present them.
var linkTypeNames = []string{"signup", "recovery", "magiclink"}

// PurposeForLinkType returns the purpose a link type stands for, or false for an unknown type.
func PurposeForLinkType(linkType string) (Purpose, bool) {
	purpose, found := linkTypes[linkType]
	return purpose, found
}

// Verify uses the token of a link sent by email and signs its user in.
func (service *Service) Verify(ctx context.Context, purpose Purpose, token string) (SignedIn, error) {
	now := service.dependencies.Now()
	userID, err := service.dependencies.Store.UseOneTimeToken(ctx, hashToken(token), purpose, now)
	if errors.Is(err, ErrInvalidLink) {
		// The store says why: unknown, used or expired.
		return SignedIn{}, err
	}
	if err != nil {
		return SignedIn{}, fmt.Errorf("use link token: %w", err)
	}
	return service.completeVerification(ctx, userID, purpose, now)
}

// VerifyCode uses the six-digit code of an email sent to this address and signs its user in.
// An unknown address gives the same error as a wrong code.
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
	err = service.dependencies.Store.UseOneTimeCode(ctx, storedUser.ID, purpose, hashToken(code), now, maximumCodeAttempts)
	if errors.Is(err, ErrInvalidLink) {
		return SignedIn{}, ErrWrongCode
	}
	if err != nil {
		return SignedIn{}, fmt.Errorf("use code: %w", err)
	}
	return service.completeVerification(ctx, storedUser.ID, purpose, now)
}

// completeVerification confirms the address, since the link or code proves access to the
// mailbox, and opens a session. Only the link sent at the account's own sign-up keeps what the
// account had before (see claimAddress).
func (service *Service) completeVerification(ctx context.Context, userID string, purpose Purpose, now time.Time) (SignedIn, error) {
	user, err := service.findUser(ctx, userID)
	if err != nil {
		return SignedIn{}, err
	}
	if err := service.claimAddress(ctx, user, purpose != PurposeEmailConfirmation, now); err != nil {
		return SignedIn{}, err
	}
	if user.EmailConfirmedAt.IsZero() {
		user.EmailConfirmedAt = now
	}
	return service.openSession(ctx, user)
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
// new account without a password; without it, an unknown address gets nothing. It returns nil
// either way, so that callers learn nothing about which accounts exist.
func (service *Service) RequestMagicLink(ctx context.Context, email string, createUser bool) error {
	if service.dependencies.Mailer == nil {
		return ErrEmailDisabled
	}
	normalizedEmail, err := normalizeEmail(email)
	if err != nil {
		return err
	}

	storedUser, err := service.dependencies.Store.FindUserByEmail(ctx, normalizedEmail)
	switch {
	case errors.Is(err, ErrUserNotFound) && !createUser:
		return nil
	case errors.Is(err, ErrUserNotFound):
		user, err := service.createPasswordlessUser(ctx, normalizedEmail, time.Time{})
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

// createPasswordlessUser registers a user without a password, confirmed at emailConfirmedAt
// (the zero time for unconfirmed). When a concurrent request registered the same address first,
// it returns that user.
func (service *Service) createPasswordlessUser(ctx context.Context, normalizedEmail string, emailConfirmedAt time.Time) (User, error) {
	user, err := service.dependencies.Store.CreateUser(ctx, NewUser{
		Email:            normalizedEmail,
		CreatedAt:        service.dependencies.Now(),
		EmailConfirmedAt: emailConfirmedAt,
	})
	if errors.Is(err, ErrEmailTaken) {
		storedUser, findErr := service.dependencies.Store.FindUserByEmail(ctx, normalizedEmail)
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

// ChangePassword sets a new password for a signed-in user and ends their other sessions: after
// a stolen account, this is what locks the thief out.
func (service *Service) ChangePassword(ctx context.Context, userID, sessionID, newPassword string) (User, error) {
	current, err := service.findUser(ctx, userID)
	if err != nil {
		return User{}, err
	}
	if err := checkPasswordStrength(newPassword, current.Email); err != nil {
		return User{}, err
	}
	passwordHash, err := service.dependencies.PasswordHasher.Hash(newPassword)
	if err != nil {
		return User{}, fmt.Errorf("hash password: %w", err)
	}

	now := service.dependencies.Now()
	if err := service.dependencies.Store.UpdatePassword(ctx, userID, passwordHash, now); err != nil {
		return User{}, fmt.Errorf("update password: %w", err)
	}
	if err := service.dependencies.Store.RevokeOtherSessions(ctx, userID, sessionID, now); err != nil {
		return User{}, fmt.Errorf("revoke other sessions: %w", err)
	}
	user, err := service.dependencies.Store.FindUserByID(ctx, userID)
	if err != nil {
		return User{}, fmt.Errorf("find user: %w", err)
	}
	return user, nil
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
	token, err := service.randomToken()
	if err != nil {
		return fmt.Errorf("generate link token: %w", err)
	}
	code, err := service.randomCode()
	if err != nil {
		return fmt.Errorf("generate code: %w", err)
	}

	now := service.dependencies.Now()
	err = service.dependencies.Store.SaveOneTimeToken(ctx, NewOneTimeToken{
		Hash:      hashToken(token),
		CodeHash:  hashToken(code),
		UserID:    user.ID,
		Purpose:   purpose,
		CreatedAt: now,
		ExpiresAt: now.Add(linkLifetime(purpose)),
	}, now.Add(-minimumEmailInterval))
	if errors.Is(err, ErrTooManyEmails) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("save link token: %w", err)
	}

	if err := service.dependencies.Mailer.Send(ctx, service.linkEmail(user.Email, purpose, token, code)); err != nil {
		return fmt.Errorf("send link: %w", err)
	}
	return nil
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
	default:
		return emailConfirmationLifetime
	}
}

func (service *Service) linkEmail(recipient string, purpose Purpose, token, code string) mail.Message {
	link := *service.dependencies.SiteURL
	query := link.Query()
	for linkType, linkPurpose := range linkTypes {
		if linkPurpose == purpose {
			query.Set("type", linkType)
		}
	}
	query.Set("token", token)
	link.RawQuery = query.Encode()
	linkAndCode := link.String() + "\n\nOr enter this code: " + code + "\n\n"

	switch purpose {
	case PurposePasswordRecovery:
		return mail.Message{
			To:      recipient,
			Subject: "Reset your password",
			Body: "Someone asked to reset the password of your account. To choose a new password, open this link:\n\n" +
				linkAndCode + "The link and the code work once and expire in 1 hour. " +
				"If you did not ask for it, ignore this email: your password stays the same.\n",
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
