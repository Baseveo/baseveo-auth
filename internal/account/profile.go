package account

import (
	"context"
	"fmt"
	"net/url"

	"github.com/baseveo/baseveo-auth/internal/emailtemplate"
)

// UserUpdate is what a signed-in user changes about themselves; nil fields stay as they are.
type UserUpdate struct {
	Password *string
	// Email starts an email change, confirmed by a link sent to the new address.
	Email *string
	// Data is merged into user_metadata.
	Data Metadata
	// RedirectTo, when not empty, is the page the email change link opens instead of SITE_URL.
	RedirectTo string
}

// UpdateUser applies update for a signed-in user. Every field is checked before anything
// changes, so that a refused field leaves the account as it was.
//
// A new email is not applied: a link goes to the new address and a notice to the current one,
// and the address changes when the link is used. The answer is the same whether or not another
// account uses the new address, so that a signed-in user learns nothing about other accounts.
// For an anonymous user, confirming the address converts the account.
//
// A user with a verified factor changes their password or address only from an aal2 session,
// and an anonymous user sets a password only once they have an address.
func (service *Service) UpdateUser(ctx context.Context, caller Caller, update UserUpdate) (User, error) {
	userID := caller.UserID
	current, err := service.findActiveUser(ctx, userID)
	if err != nil {
		return User{}, err
	}
	if update.Password != nil || update.Email != nil {
		if err := requireAAL2(caller, current); err != nil {
			return User{}, err
		}
	}
	if update.Password != nil && current.IsAnonymous {
		return User{}, ErrAnonymousUser
	}

	newEmail := ""
	if update.Email != nil {
		if service.dependencies.Mailer == nil {
			return User{}, ErrEmailDisabled
		}
		newEmail, err = normalizeEmail(*update.Email)
		if err != nil {
			return User{}, err
		}
	}
	page, err := service.emailRedirect(update.RedirectTo)
	if err != nil {
		return User{}, err
	}
	if update.Password != nil {
		if err := checkPasswordStrength(*update.Password, current.Email, service.passwordMinLength()); err != nil {
			return User{}, err
		}
	}
	if update.Data != nil {
		if err := current.UserMetadata.Merged(update.Data).checkSize("data", MaximumUserMetadataBytes); err != nil {
			return User{}, err
		}
	}

	// The email change goes first: it is the one step that can still be refused, when a link
	// was sent less than a minute ago.
	if newEmail != "" && newEmail != current.Email {
		if err := service.requestEmailChange(ctx, current, newEmail, page); err != nil {
			return User{}, err
		}
	}
	if update.Data != nil {
		_, err := service.dependencies.Store.UpdateUser(ctx, userID, func(stored *StoredUser) error {
			stored.UserMetadata = stored.UserMetadata.Merged(update.Data)
			// Checked again inside the transaction: another request may have grown it meanwhile.
			return stored.UserMetadata.checkSize("data", MaximumUserMetadataBytes)
		}, service.dependencies.Now())
		if err != nil {
			return User{}, fmt.Errorf("update user_metadata: %w", err)
		}
	}
	if update.Password != nil {
		// A password changed together with the email keeps the change just requested.
		if err := service.changePassword(ctx, userID, caller.SessionID, *update.Password, update.Email == nil); err != nil {
			return User{}, err
		}
	}
	return service.findUser(ctx, userID)
}

// requestEmailChange sends a link that opens page to newEmail and a notice to the current address, if any, and
// records the pending address. A link sent less than a minute ago gives ErrTooManyEmails: the caller is
// signed in and asked for it, so telling them reveals nothing.
func (service *Service) requestEmailChange(ctx context.Context, current User, newEmail string, page *url.URL) error {
	issued, err := service.issueLink(ctx, current.ID, PurposeEmailChange, newEmail, true)
	if err != nil {
		return err
	}
	now := service.dependencies.Now()
	_, err = service.dependencies.Store.UpdateUser(ctx, current.ID, func(stored *StoredUser) error {
		stored.NewEmail = newEmail
		return nil
	}, now)
	if err != nil {
		return fmt.Errorf("record pending email: %w", err)
	}
	link := emailtemplate.Data{Email: current.Email, NewEmail: newEmail, Link: service.linkURL(PurposeEmailChange, issued.Token, page), Code: issued.Code}
	if err := service.sendEmail(ctx, emailtemplate.EmailChange, newEmail, link); err != nil {
		return fmt.Errorf("send email change link: %w", err)
	}
	if current.Email == "" {
		// An anonymous user has no address to warn.
		return nil
	}
	// The notice tells the current address about a change it does not confirm, so that the owner
	// notices when someone with a stolen session moves the account away.
	notice := emailtemplate.Data{Email: current.Email, NewEmail: newEmail}
	if err := service.sendEmail(ctx, emailtemplate.EmailChangeNotice, current.Email, notice); err != nil {
		return fmt.Errorf("send email change notice: %w", err)
	}
	return nil
}

// Settings are what an application needs to show the right sign-in options.
type Settings struct {
	// Providers lists EmailProvider then the configured OAuth providers.
	Providers                 []string
	EmailEnabled              bool
	EmailConfirmationRequired bool
	MFAEnabled                bool
	AnonymousSignInEnabled    bool
	// PasswordMinLength lets a sign-up form tell the rule before the user submits.
	PasswordMinLength int
}

// Settings returns the public settings of the service.
func (service *Service) Settings() Settings {
	return Settings{
		Providers:                 append([]string{EmailProvider}, service.OAuthProviderNames()...),
		EmailEnabled:              service.dependencies.Mailer != nil,
		EmailConfirmationRequired: service.dependencies.EmailConfirmationRequired,
		MFAEnabled:                service.MFAEnabled(),
		AnonymousSignInEnabled:    service.dependencies.AnonymousSignInEnabled,
		PasswordMinLength:         service.passwordMinLength(),
	}
}

// passwordMinLength is the fewest characters a password may have; NewService has checked it.
func (service *Service) passwordMinLength() int {
	return service.dependencies.PasswordMinLength
}
