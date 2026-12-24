package account

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"
)

// deletedEmailDomain receives no mail (RFC 2606): a softly deleted user's address becomes
// <id>@deleted.invalid, which frees the real address and stays unique.
const deletedEmailDomain = "deleted.invalid"

// ListUsers returns a page of users, newest first, without the softly deleted. The email filter
// ignores case.
func (service *Service) ListUsers(ctx context.Context, query UserQuery) (UsersPage, error) {
	query.EmailContains = strings.ToLower(strings.TrimSpace(query.EmailContains))
	page, err := service.dependencies.Store.ListUsers(ctx, query)
	if err != nil {
		return UsersPage{}, fmt.Errorf("list users: %w", err)
	}
	return page, nil
}

// GetUser returns a user, softly deleted or not, or ErrUserNotFound.
func (service *Service) GetUser(ctx context.Context, id string) (User, error) {
	user, err := service.dependencies.Store.FindUserByID(ctx, id)
	if errors.Is(err, ErrUserNotFound) {
		return User{}, ErrUserNotFound
	}
	if err != nil {
		return User{}, fmt.Errorf("find user: %w", err)
	}
	return user, nil
}

// AdminUpdate is what an administrator changes about a user; nil fields stay as they are.
type AdminUpdate struct {
	// Email is applied at once and counts as confirmed: the administrator vouches for it.
	Email    *string
	Password *string
	// ConfirmEmail confirms the address.
	ConfirmEmail bool
	// UserMetadata and AppMetadata are merged into the user's.
	UserMetadata Metadata
	AppMetadata  Metadata
	// Ban bans the user for this long from now, or lifts the ban when it is zero.
	Ban *time.Duration
}

// UpdateUserAsAdmin applies update to a user who is not softly deleted. A new password or a ban
// ends every session of the user. An email converts an anonymous user at once; a password alone
// is refused for them, as it would be useless without an address.
func (service *Service) UpdateUserAsAdmin(ctx context.Context, id string, update AdminUpdate) (User, error) {
	current, err := service.GetUser(ctx, id)
	if err != nil {
		return User{}, err
	}
	if !current.DeletedAt.IsZero() {
		return User{}, ErrUserNotFound
	}

	email := current.Email
	if update.Email != nil {
		if email, err = normalizeEmail(*update.Email); err != nil {
			return User{}, err
		}
	}
	passwordHash := ""
	if update.Password != nil && current.IsAnonymous && update.Email == nil {
		return User{}, ErrAnonymousUser
	}
	if update.Password != nil {
		if err := checkPasswordStrength(*update.Password, email, service.passwordMinLength()); err != nil {
			return User{}, err
		}
		if passwordHash, err = service.dependencies.PasswordHasher.Hash(*update.Password); err != nil {
			return User{}, fmt.Errorf("hash password: %w", err)
		}
	}
	if err := checkNoReservedKeys(update.AppMetadata); err != nil {
		return User{}, err
	}

	now := service.dependencies.Now()
	updated, err := service.dependencies.Store.UpdateUser(ctx, id, func(stored *StoredUser) error {
		if update.Email != nil && email != stored.Email {
			stored.Email, stored.NewEmail = email, ""
			stored.EmailConfirmedAt = now
			stored.IsAnonymous = false
		}
		if update.ConfirmEmail && stored.EmailConfirmedAt.IsZero() {
			stored.EmailConfirmedAt = now
		}
		if passwordHash != "" {
			stored.PasswordHash = passwordHash
		}
		if update.UserMetadata != nil {
			stored.UserMetadata = stored.UserMetadata.Merged(update.UserMetadata)
			if err := stored.UserMetadata.checkSize("user_metadata", MaximumUserMetadataBytes); err != nil {
				return err
			}
		}
		if update.AppMetadata != nil {
			stored.AppMetadata = stored.AppMetadata.Merged(update.AppMetadata)
			if err := stored.AppMetadata.checkSize("app_metadata", MaximumAppMetadataBytes); err != nil {
				return err
			}
		}
		if update.Ban != nil {
			stored.BannedUntil = time.Time{}
			if *update.Ban > 0 {
				stored.BannedUntil = now.Add(*update.Ban)
			}
		}
		return nil
	}, now)
	if err != nil {
		var metadataError *MetadataError
		if errors.As(err, &metadataError) || errors.Is(err, ErrEmailTaken) || errors.Is(err, ErrUserNotFound) {
			return User{}, err
		}
		return User{}, fmt.Errorf("update user: %w", err)
	}

	if passwordHash != "" || (update.Ban != nil && *update.Ban > 0) {
		if err := service.dependencies.Store.RevokeAllSessions(ctx, id, now); err != nil {
			return User{}, fmt.Errorf("revoke sessions: %w", err)
		}
	}
	return updated, nil
}

// DeleteUser removes a user and ends their sessions. Access tokens already issued stay valid
// until they expire, as after a sign-out.
//
// A soft deletion keeps the row, for tables that reference it: it frees the address, removes
// the password, the metadata and the OAuth identities, ends the sessions and records deleted_at.
// Deleting softly a user already deleted softly changes nothing.
func (service *Service) DeleteUser(ctx context.Context, id string, soft bool) error {
	if !soft {
		if err := service.dependencies.Store.DeleteUser(ctx, id); err != nil {
			return fmt.Errorf("delete user: %w", err)
		}
		return nil
	}

	now := service.dependencies.Now()
	_, err := service.dependencies.Store.UpdateUser(ctx, id, func(stored *StoredUser) error {
		if !stored.DeletedAt.IsZero() {
			return nil
		}
		stored.Email = stored.ID + "@" + deletedEmailDomain
		stored.NewEmail, stored.EmailChangeConfirmedBy, stored.PasswordHash = "", "", ""
		stored.UserMetadata, stored.AppMetadata = Metadata{}, Metadata{}
		stored.BannedUntil, stored.DeletedAt = time.Time{}, now
		return nil
	}, now)
	if err != nil {
		return fmt.Errorf("delete user softly: %w", err)
	}
	if err := service.dependencies.Store.RevokeAllSessions(ctx, id, now); err != nil {
		return fmt.Errorf("revoke sessions: %w", err)
	}
	if err := service.dependencies.Store.DeleteIdentities(ctx, id); err != nil {
		return fmt.Errorf("delete identities: %w", err)
	}
	if err := service.dependencies.Store.DeleteFactors(ctx, id); err != nil {
		return fmt.Errorf("delete factors: %w", err)
	}
	return nil
}

// LinkRequest asks for a link without sending it.
type LinkRequest struct {
	// Type is a link type: signup, invite, magiclink, recovery or email_change.
	Type  string
	Email string
	// Password is required for signup.
	Password string
	// NewEmail is required for email_change.
	NewEmail string
	// Data is the user_metadata of the user signup and invite create.
	Data Metadata
	// RedirectTo, when not empty, is the page the link opens instead of SITE_URL.
	RedirectTo string
}

// GeneratedLink is a link and its code, for the application to send by its own means.
type GeneratedLink struct {
	Link string
	Code string
	// Type is the link type to send to POST /verify.
	Type string
	User User
}

// GenerateLink creates the token of an email link and returns the link instead of sending it.
// signup and invite create the user, and give ErrEmailTaken for a registered address; the other
// types need an existing user, or give ErrUserNotFound. Links are not throttled here.
func (service *Service) GenerateLink(ctx context.Context, request LinkRequest) (GeneratedLink, error) {
	if service.dependencies.SiteURL == nil {
		return GeneratedLink{}, ErrLinksDisabled
	}
	purpose, known := PurposeForLinkType(request.Type)
	if !known {
		return GeneratedLink{}, ErrInvalidLinkType
	}
	if err := request.Data.checkSize("data", MaximumUserMetadataBytes); err != nil {
		return GeneratedLink{}, err
	}
	page, err := service.emailRedirect(request.RedirectTo)
	if err != nil {
		return GeneratedLink{}, err
	}

	user, address, err := service.linkTarget(ctx, purpose, request)
	if err != nil {
		return GeneratedLink{}, err
	}
	issued, err := service.issueLink(ctx, user.ID, purpose, address, false)
	if err != nil {
		return GeneratedLink{}, err
	}
	return GeneratedLink{Link: service.linkURL(purpose, issued.Token, page), Code: issued.Code, Type: request.Type, User: user}, nil
}

// linkTarget finds or creates the user a generated link is for, and gives the address an
// email_change link confirms.
func (service *Service) linkTarget(ctx context.Context, purpose Purpose, request LinkRequest) (User, string, error) {
	switch purpose {
	case PurposeEmailConfirmation:
		user, err := service.registerUser(ctx, request.Email, request.Password, time.Time{}, request.Data)
		return user, "", err
	case PurposeInvite:
		user, err := service.createInvitedUser(ctx, request.Email, request.Data)
		return user, "", err
	}

	normalizedEmail, err := normalizeEmail(request.Email)
	if err != nil {
		return User{}, "", err
	}
	storedUser, err := service.dependencies.Store.FindUserByEmail(ctx, normalizedEmail)
	if errors.Is(err, ErrUserNotFound) {
		return User{}, "", ErrUserNotFound
	}
	if err != nil {
		return User{}, "", fmt.Errorf("find user: %w", err)
	}
	if purpose != PurposeEmailChange {
		return storedUser.User, "", nil
	}

	newEmail, err := normalizeEmail(request.NewEmail)
	if err != nil {
		return User{}, "", &NewEmailError{}
	}
	user, err := service.dependencies.Store.UpdateUser(ctx, storedUser.ID, func(stored *StoredUser) error {
		// The administrator stands in for the current address of a secure email change: the
		// generated link applies the change alone.
		stored.NewEmail, stored.EmailChangeConfirmedBy = newEmail, CurrentAddress
		return nil
	}, service.dependencies.Now())
	if err != nil {
		return User{}, "", fmt.Errorf("record pending email: %w", err)
	}
	return user, newEmail, nil
}

// NewEmailError refuses the new_email of an email_change link. It wraps ErrInvalidEmail, and
// tells handlers which field to name.
type NewEmailError struct{}

func (*NewEmailError) Error() string { return ErrInvalidEmail.Error() }

func (*NewEmailError) Unwrap() error { return ErrInvalidEmail }

// Invite creates a user without a password and emails them an invitation link, whose use
// confirms the address and opens a session. An address already registered gives ErrEmailTaken:
// the caller is the application's server, not a stranger probing for accounts. redirectTo, when
// not empty, is the page the link opens instead of SITE_URL.
func (service *Service) Invite(ctx context.Context, email string, data Metadata, redirectTo string) (User, error) {
	if service.dependencies.Mailer == nil {
		return User{}, ErrEmailDisabled
	}
	if err := data.checkSize("data", MaximumUserMetadataBytes); err != nil {
		return User{}, err
	}
	page, err := service.emailRedirect(redirectTo)
	if err != nil {
		return User{}, err
	}
	if err := service.admitEmail(ctx); err != nil {
		return User{}, err
	}
	user, err := service.createInvitedUser(ctx, email, data)
	if err != nil {
		return User{}, err
	}
	if err := service.sendLink(ctx, user, PurposeInvite, page); err != nil {
		return User{}, err
	}
	return user, nil
}

func (service *Service) createInvitedUser(ctx context.Context, email string, data Metadata) (User, error) {
	normalizedEmail, err := normalizeEmail(email)
	if err != nil {
		return User{}, err
	}
	user, err := service.dependencies.Store.CreateUser(ctx, NewUser{
		Email:        normalizedEmail,
		CreatedAt:    service.dependencies.Now(),
		UserMetadata: data,
		Provider:     EmailProvider,
	})
	if errors.Is(err, ErrEmailTaken) {
		return User{}, ErrEmailTaken
	}
	if err != nil {
		return User{}, fmt.Errorf("create user: %w", err)
	}
	return user, nil
}
