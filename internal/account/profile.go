package account

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"time"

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
	// CurrentPassword and Nonce are the fresh proofs a password or email change may come with
	// (see requireFreshProof): the user's password, or a code from Reauthenticate.
	CurrentPassword string
	Nonce           string
}

// reauthenticationWindow is how long a fresh proof lets the session change the password or the
// email address: long enough to type a new password, too short to be kept for later.
const reauthenticationWindow = 5 * time.Minute

// Errors of reauthentication.
var (
	ErrReauthenticationNeeded = errors.New("this change needs a fresh proof: send current_password, " +
		"or the code of POST /reauthenticate as nonce, or verify a second factor in this session first")
	ErrReauthenticationNotValid = errors.New("wrong current password, or wrong, used or expired reauthentication code")
	// ErrOtherAddressMustConfirm answers the first of the two confirmations of a secure email
	// change.
	ErrOtherAddressMustConfirm = errors.New("confirmed: the address changes once the link or code sent to the other address is used too")
)

// UpdateUser applies update for a signed-in user. Every field is checked before anything
// changes, so that a refused field leaves the account as it was.
//
// A new email is not applied: a link goes to the new address and a notice to the current one,
// and the address changes when the link is used. The answer is the same whether or not another
// account uses the new address, so that a signed-in user learns nothing about other accounts.
// For an anonymous user, confirming the address converts the account.
//
// A user with a verified factor changes their password or address only from an aal2 session,
// and an anonymous user sets a password only once they have an address. A password or address
// change also needs a fresh proof (see requireFreshProof), however recent the session, so that a
// stolen token cannot lock its owner out; an anonymous user giving their first address needs
// none.
func (service *Service) UpdateUser(ctx context.Context, caller Caller, update UserUpdate) (UpdatedUser, error) {
	userID := caller.UserID
	current, err := service.findActiveUser(ctx, userID)
	if err != nil {
		return UpdatedUser{}, err
	}
	if update.Password != nil || update.Email != nil {
		if err := requireAAL2(caller, current); err != nil {
			return UpdatedUser{}, err
		}
	}
	if update.Password != nil && current.IsAnonymous {
		return UpdatedUser{}, ErrAnonymousUser
	}

	newEmail := ""
	if update.Email != nil {
		if service.dependencies.Mailer == nil {
			return UpdatedUser{}, ErrEmailDisabled
		}
		newEmail, err = normalizeEmail(*update.Email)
		if err != nil {
			return UpdatedUser{}, err
		}
	}
	page, err := service.emailRedirect(update.RedirectTo)
	if err != nil {
		return UpdatedUser{}, err
	}
	if update.Password != nil {
		if err := checkPasswordStrength(*update.Password, current.Email, service.passwordMinLength()); err != nil {
			return UpdatedUser{}, err
		}
	}
	if update.Data != nil {
		if err := current.UserMetadata.Merged(update.Data).checkSize("data", MaximumUserMetadataBytes); err != nil {
			return UpdatedUser{}, err
		}
	}
	if newEmail != "" {
		if err := service.admitEmail(ctx); err != nil {
			return UpdatedUser{}, err
		}
	}
	// Checked after the fields, so that a refused field does not use up the proof.
	if (update.Password != nil || update.Email != nil) && !current.IsAnonymous {
		if err := service.requireFreshProof(ctx, caller, current, update); err != nil {
			return UpdatedUser{}, err
		}
	}

	// The email change goes first: it is the one step that can still be refused, when a link
	// was sent less than a minute ago.
	if newEmail != "" && newEmail != current.Email {
		if err := service.requestEmailChange(ctx, current, newEmail, page); err != nil {
			return UpdatedUser{}, err
		}
	}
	if update.Data != nil {
		_, err := service.dependencies.Store.UpdateUser(ctx, userID, func(stored *StoredUser) error {
			stored.UserMetadata = stored.UserMetadata.Merged(update.Data)
			// Checked again inside the transaction: another request may have grown it meanwhile.
			return stored.UserMetadata.checkSize("data", MaximumUserMetadataBytes)
		}, service.dependencies.Now())
		if err != nil {
			return UpdatedUser{}, fmt.Errorf("update user_metadata: %w", err)
		}
	}
	var applicationSession *ApplicationSession
	if update.Password != nil {
		// A password changed together with the email keeps the change just requested.
		if applicationSession, err = service.changePassword(ctx, caller, *update.Password, update.Email == nil); err != nil {
			return UpdatedUser{}, err
		}
	}
	user, err := service.findUser(ctx, userID)
	if err != nil {
		return UpdatedUser{}, err
	}
	return UpdatedUser{User: user, ApplicationSession: applicationSession}, nil
}

// requireFreshProof accepts a password or address change that comes with a fresh proof of who
// the caller is, given for this change in this session, whatever the session's age:
//   - the current password, counted with failed sign-ins (see SignInWithPassword);
//   - or a code from Reauthenticate, which only works in the session that asked for it;
//   - or a proof the session made within reauthenticationWindow: a second factor or recovery
//     code verified in it, or the password recovery link that opened it. Using it clears it,
//     so that it covers one change.
//
// A wrong password or code gives ErrReauthenticationNotValid; no proof gives
// ErrReauthenticationNeeded.
func (service *Service) requireFreshProof(ctx context.Context, caller Caller, current User, update UserUpdate) error {
	now := service.dependencies.Now()
	switch {
	case update.CurrentPassword != "":
		return service.checkCurrentPassword(ctx, current, update.CurrentPassword)
	case update.Nonce != "":
		_, err := service.dependencies.Store.UseOneTimeCode(ctx, caller.UserID, PurposeReauthentication, boundCodeHash(caller.SessionID, update.Nonce), now, codeLimits)
		switch {
		case errors.Is(err, ErrTooManyCodeAttempts):
			return err
		case errors.Is(err, ErrInvalidLink):
			return ErrReauthenticationNotValid
		case err != nil:
			return fmt.Errorf("use reauthentication code: %w", err)
		}
		return nil
	}
	var err error
	if notBefore := now.Add(-reauthenticationWindow); caller.CredentialID != "" {
		err = service.dependencies.Store.UseCredentialReauthentication(ctx, caller.UserID, caller.CredentialID, notBefore)
	} else {
		err = service.dependencies.Store.UseReauthentication(ctx, caller.UserID, caller.SessionID, notBefore)
	}
	if err != nil && !errors.Is(err, ErrReauthenticationNeeded) {
		return fmt.Errorf("use session reauthentication: %w", err)
	}
	return err
}

// checkCurrentPassword accepts the password of current. A wrong one counts as a failed sign-in
// of the address, so that a stolen session cannot guess it faster than a sign-in form.
func (service *Service) checkCurrentPassword(ctx context.Context, current User, password string) error {
	if len(password) > maximumPasswordBytes {
		return ErrReauthenticationNotValid
	}
	err := service.dependencies.Store.ReservePasswordAttempt(ctx, current.Email, service.dependencies.Now(), passwordFailureLimit)
	if errors.Is(err, ErrTooManySignInAttempts) {
		return err
	}
	if err != nil {
		return fmt.Errorf("reserve password attempt: %w", err)
	}
	stored, err := service.dependencies.Store.FindUserByEmail(ctx, current.Email)
	if err != nil {
		return fmt.Errorf("find user: %w", err)
	}
	if stored.PasswordHash == "" {
		// A user who signs in with links or OAuth has no password to give.
		return ErrReauthenticationNotValid
	}
	matches, err := service.dependencies.PasswordHasher.Verify(password, stored.PasswordHash)
	if err != nil {
		return fmt.Errorf("verify password: %w", err)
	}
	if !matches {
		return ErrReauthenticationNotValid
	}
	if err := service.dependencies.Store.ClearPasswordFailures(ctx, current.Email); err != nil {
		return fmt.Errorf("clear password failures: %w", err)
	}
	return nil
}

// Reauthenticate emails a six-digit code to the caller's address. Sent back as the nonce of a
// password or email change from the same session within reauthenticationWindow, it proves the
// change comes from the owner of the address. A code sent less than a minute ago gives
// ErrTooManyEmails.
func (service *Service) Reauthenticate(ctx context.Context, caller Caller) error {
	if service.dependencies.Mailer == nil {
		return ErrEmailDisabled
	}
	current, err := service.findActiveUser(ctx, caller.UserID)
	if err != nil {
		return err
	}
	if current.IsAnonymous || current.Email == "" {
		return ErrAnonymousUser
	}
	if err := service.admitEmail(ctx); err != nil {
		return err
	}
	issued, err := service.issueBoundLink(ctx, current.ID, PurposeReauthentication, current.Email, caller.SessionID, true)
	if err != nil {
		return err
	}
	if err := service.sendEmail(ctx, emailtemplate.Reauthentication, issued, current.Email, emailtemplate.Data{Email: current.Email, Code: issued.Code}); err != nil {
		return fmt.Errorf("send reauthentication code: %w", err)
	}
	return nil
}

// requestEmailChange sends a link that opens page to newEmail, records the pending address, and
// tells the current address, if any. For a secure email change, the current address gets a
// link that must confirm the change too; otherwise it gets a notice. A link sent less than a
// minute ago gives ErrTooManyEmails: the caller is signed in and asked for it, so telling them
// reveals nothing.
func (service *Service) requestEmailChange(ctx context.Context, current User, newEmail string, page *url.URL) error {
	issued, err := service.issueLink(ctx, current.ID, PurposeEmailChange, newEmail, true)
	if err != nil {
		return err
	}
	secure := service.secureEmailChange(current)
	var issuedForCurrent issuedLink
	if secure {
		var token NewOneTimeToken
		issuedForCurrent, token, err = service.drawLink(current.ID, PurposeEmailChange, current.Email, "")
		if err != nil {
			return err
		}
		if err := service.dependencies.Store.AddOneTimeToken(ctx, token); err != nil {
			return fmt.Errorf("save link token for the current address: %w", err)
		}
	}
	now := service.dependencies.Now()
	_, err = service.dependencies.Store.UpdateUser(ctx, current.ID, func(stored *StoredUser) error {
		// A new request starts over: a confirmation of an earlier one no longer counts.
		stored.NewEmail, stored.EmailChangeConfirmedBy = newEmail, ""
		return nil
	}, now)
	if err != nil {
		return fmt.Errorf("record pending email: %w", err)
	}
	link := emailtemplate.Data{Email: current.Email, NewEmail: newEmail, Link: service.linkURL(PurposeEmailChange, issued.Token, page), Code: issued.Code}
	if err := service.sendEmail(ctx, emailtemplate.EmailChange, issued, newEmail, link); err != nil {
		return fmt.Errorf("send email change link: %w", err)
	}
	if current.Email == "" {
		// An anonymous user has no address to warn.
		return nil
	}
	if secure {
		confirmation := emailtemplate.Data{
			Email: current.Email, NewEmail: newEmail, Link: service.linkURL(PurposeEmailChange, issuedForCurrent.Token, page), Code: issuedForCurrent.Code,
		}
		if err := service.sendEmail(ctx, emailtemplate.EmailChangeCurrent, issuedForCurrent, current.Email, confirmation); err != nil {
			return fmt.Errorf("send email change link to the current address: %w", err)
		}
		return nil
	}
	// The notice tells the current address about a change it does not confirm, so that the owner
	// notices when someone with a stolen session moves the account away.
	notice := emailtemplate.Data{Email: current.Email, NewEmail: newEmail}
	withoutLink := issuedLink{UserID: current.ID, ExpiresAt: now.Add(noticeLifetime)}
	if err := service.sendEmail(ctx, emailtemplate.EmailChangeNotice, withoutLink, current.Email, notice); err != nil {
		return fmt.Errorf("send email change notice: %w", err)
	}
	return nil
}

// secureEmailChange reports whether an email change of user needs both addresses to confirm
// it. An anonymous user has no current address, so the new one confirms alone.
func (service *Service) secureEmailChange(user User) bool {
	return !service.dependencies.SecureEmailChangeDisabled && user.Email != ""
}

// emailChangeConfirmer tells which address of the pending secure email change of stored a
// token sent to address confirms. A token sent to neither confirms a change that was replaced
// or cancelled since, and gives ErrUnknownLink.
func emailChangeConfirmer(stored StoredUser, address string) (string, error) {
	switch {
	case stored.NewEmail != "" && address == stored.NewEmail:
		return NewAddress, nil
	case stored.NewEmail != "" && address == stored.Email:
		return CurrentAddress, nil
	default:
		return "", ErrUnknownLink
	}
}

// Settings are what an application needs to show the right sign-in options.
type Settings struct {
	// Providers lists EmailProvider then the configured OAuth providers.
	Providers []string
	// SignUpEnabled tells an application whether to show a sign-up form.
	SignUpEnabled             bool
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
		SignUpEnabled:             !service.dependencies.SignUpDisabled,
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
