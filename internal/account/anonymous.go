package account

import (
	"context"
	"errors"
	"fmt"
)

// AnonymousProvider is the provider of users who signed in anonymously, in app_metadata.
const AnonymousProvider = "anonymous"

// ErrAnonymousSignInDisabled refuses POST /anonymous unless ANONYMOUS_SIGN_IN_ENABLED is set.
var ErrAnonymousSignInDisabled = errors.New("anonymous sign-in is disabled: set ANONYMOUS_SIGN_IN_ENABLED=true")

// SignInAnonymously creates a user without address or password and signs them in, so that an
// application can keep what a visitor does before they sign up. data becomes
// the user's user_metadata. The user keeps their ID, and so their rows, once they give an address.
func (service *Service) SignInAnonymously(ctx context.Context, data Metadata) (SignedIn, error) {
	if !service.dependencies.AnonymousSignInEnabled {
		return SignedIn{}, ErrAnonymousSignInDisabled
	}
	if err := data.checkSize("data", MaximumUserMetadataBytes); err != nil {
		return SignedIn{}, err
	}
	user, err := service.dependencies.Store.CreateUser(ctx, NewUser{
		CreatedAt:    service.dependencies.Now(),
		UserMetadata: data,
		Provider:     AnonymousProvider,
		IsAnonymous:  true,
	})
	if err != nil {
		return SignedIn{}, fmt.Errorf("create anonymous user: %w", err)
	}
	return service.openSession(ctx, user, "", MethodAnonymous)
}
