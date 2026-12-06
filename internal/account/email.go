package account

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/baseveo/baseveo-auth/internal/mail"
)

const (
	emailConfirmationLifetime = 24 * time.Hour
	passwordRecoveryLifetime  = time.Hour
	// minimumEmailInterval keeps anyone from flooding a mailbox by asking for links in a loop.
	minimumEmailInterval = time.Minute
)

// linkTypes are the values of the type parameter in email links and in POST /verify.
var linkTypes = map[string]Purpose{
	"signup":   PurposeEmailConfirmation,
	"recovery": PurposePasswordRecovery,
}

// PurposeForLinkType returns the purpose a link type stands for, or false for an unknown type.
func PurposeForLinkType(linkType string) (Purpose, bool) {
	purpose, found := linkTypes[linkType]
	return purpose, found
}

// Verify uses a link sent by email and signs its user in. Either link proves access to the
// mailbox, so both confirm the address.
func (service *Service) Verify(ctx context.Context, purpose Purpose, token string) (SignedIn, error) {
	now := service.dependencies.Now()
	userID, err := service.dependencies.Store.UseOneTimeToken(ctx, hashToken(token), purpose, now)
	if errors.Is(err, ErrInvalidLink) {
		return SignedIn{}, ErrInvalidLink
	}
	if err != nil {
		return SignedIn{}, fmt.Errorf("use link token: %w", err)
	}

	if err := service.dependencies.Store.ConfirmEmail(ctx, userID, now); err != nil {
		return SignedIn{}, fmt.Errorf("confirm email: %w", err)
	}
	user, err := service.dependencies.Store.FindUserByID(ctx, userID)
	if err != nil {
		return SignedIn{}, fmt.Errorf("find user: %w", err)
	}
	return service.openSession(ctx, user)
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
	if err := checkPasswordStrength(newPassword); err != nil {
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

// sendLink stores a new one-time token for the user and emails them the link that carries it.
// A link sent less than a minute ago means no new email; the caller still reports success, so
// that the answer does not depend on what was asked before.
func (service *Service) sendLink(ctx context.Context, user User, purpose Purpose) error {
	token, err := service.randomToken()
	if err != nil {
		return fmt.Errorf("generate link token: %w", err)
	}

	now := service.dependencies.Now()
	lifetime := emailConfirmationLifetime
	if purpose == PurposePasswordRecovery {
		lifetime = passwordRecoveryLifetime
	}
	err = service.dependencies.Store.SaveOneTimeToken(ctx, NewOneTimeToken{
		Hash:      hashToken(token),
		UserID:    user.ID,
		Purpose:   purpose,
		CreatedAt: now,
		ExpiresAt: now.Add(lifetime),
	}, now.Add(-minimumEmailInterval))
	if errors.Is(err, ErrTooManyEmails) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("save link token: %w", err)
	}

	if err := service.dependencies.Mailer.Send(ctx, service.linkEmail(user.Email, purpose, token)); err != nil {
		return fmt.Errorf("send link: %w", err)
	}
	return nil
}

func (service *Service) linkEmail(recipient string, purpose Purpose, token string) mail.Message {
	link := *service.dependencies.SiteURL
	query := link.Query()
	for linkType, linkPurpose := range linkTypes {
		if linkPurpose == purpose {
			query.Set("type", linkType)
		}
	}
	query.Set("token", token)
	link.RawQuery = query.Encode()

	if purpose == PurposePasswordRecovery {
		return mail.Message{
			To:      recipient,
			Subject: "Reset your password",
			Body: "Someone asked to reset the password of your account. To choose a new password, open this link:\n\n" +
				link.String() + "\n\nThe link works once and expires in 1 hour. " +
				"If you did not ask for it, ignore this email: your password stays the same.\n",
		}
	}
	return mail.Message{
		To:      recipient,
		Subject: "Confirm your email address",
		Body: "To confirm your email address, open this link:\n\n" +
			link.String() + "\n\nThe link works once and expires in 24 hours. " +
			"If you did not create an account, ignore this email.\n",
	}
}
