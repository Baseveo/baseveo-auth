package account

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/baseveo/baseveo-auth/internal/oauth"
)

const (
	// oauthFlowLifetime gives the user time to sign in at the provider.
	oauthFlowLifetime = 10 * time.Minute
	// authCodeLifetime is short: the application exchanges the code as soon as it gets it.
	authCodeLifetime = 5 * time.Minute
)

// pkceChallenge matches an S256 challenge: the unpadded base64url SHA-256 of a verifier.
var pkceChallenge = regexp.MustCompile(`^[A-Za-z0-9_-]{43}$`)

// OAuthProvider signs users in with one provider.
type OAuthProvider interface {
	AuthorizationURL(ctx context.Context, authorization oauth.AuthorizationRequest) (string, error)
	Exchange(ctx context.Context, exchange oauth.CodeExchange) (oauth.Profile, error)
}

// OAuthStart is what an application sends to start an OAuth sign-in.
type OAuthStart struct {
	Provider            string
	RedirectTo          string
	CodeChallenge       string
	CodeChallengeMethod string
}

// OAuthError is a failure once the provider has redirected back: the browser returns to the
// application's RedirectURL, which carries Code, and Err holds the cause for the logs.
type OAuthError struct {
	RedirectURL string
	Code        string
	Err         error
}

func (oauthError *OAuthError) Error() string {
	return fmt.Sprintf("OAuth sign-in failed (%s): %v", oauthError.Code, oauthError.Err)
}

func (oauthError *OAuthError) Unwrap() error { return oauthError.Err }

// OAuth error codes sent back to the application.
const (
	OAuthAccessDenied     = "access_denied"
	OAuthEmailNotVerified = "email_not_verified"
	OAuthServerError      = "server_error"
	OAuthSignUpDisabled   = "signup_disabled"
)

// OAuthProviderNames lists the configured sign-in providers, in alphabetical order.
func (service *Service) OAuthProviderNames() []string {
	return slices.Sorted(maps.Keys(service.dependencies.OAuthProviders))
}

// StartOAuth checks the application's request, remembers it, and returns the provider URL to
// send the browser to.
func (service *Service) StartOAuth(ctx context.Context, start OAuthStart) (string, error) {
	provider, found := service.dependencies.OAuthProviders[start.Provider]
	if !found {
		return "", ErrUnknownProvider
	}
	if start.CodeChallengeMethod != "S256" || !pkceChallenge.MatchString(start.CodeChallenge) {
		return "", ErrInvalidCodeChallenge
	}
	redirectTo, err := service.allowedRedirect(start.RedirectTo)
	if err != nil {
		return "", err
	}

	state, err := service.randomToken()
	if err != nil {
		return "", fmt.Errorf("generate OAuth state: %w", err)
	}
	providerVerifier, err := service.randomToken()
	if err != nil {
		return "", fmt.Errorf("generate provider code verifier: %w", err)
	}
	nonce, err := service.randomToken()
	if err != nil {
		return "", fmt.Errorf("generate OpenID Connect nonce: %w", err)
	}

	now := service.dependencies.Now()
	err = service.dependencies.Store.SaveOAuthFlow(ctx, OAuthFlow{
		StateHash:            hashToken(state),
		Provider:             start.Provider,
		RedirectTo:           redirectTo,
		CodeChallenge:        start.CodeChallenge,
		ProviderCodeVerifier: providerVerifier,
		Nonce:                nonce,
		CreatedAt:            now,
		ExpiresAt:            now.Add(oauthFlowLifetime),
	})
	if err != nil {
		return "", fmt.Errorf("save OAuth flow: %w", err)
	}
	providerURL, err := provider.AuthorizationURL(ctx, oauth.AuthorizationRequest{
		State: state, CodeChallenge: s256(providerVerifier), Nonce: nonce, RedirectURI: service.callbackURL(),
	})
	if err != nil {
		return "", fmt.Errorf("build %s authorization URL: %w", start.Provider, err)
	}
	return providerURL, nil
}

// OAuthCallback is what the provider sends back with the browser, in the query or, for Apple, in
// a form POST.
type OAuthCallback struct {
	State string
	Code  string
	// Error is set when the user refused or the provider failed.
	Error string
	// User is Apple's user parameter, with the name, at the first sign-in.
	User string
}

// FinishOAuth handles the provider's redirect and returns the application URL that carries the
// authorization code. A state that is unknown, used or expired gives ErrInvalidOAuthState; any
// later failure gives an *OAuthError, so that the browser can still go back to the application.
func (service *Service) FinishOAuth(ctx context.Context, callback OAuthCallback) (string, error) {
	now := service.dependencies.Now()
	flow, err := service.dependencies.Store.TakeOAuthFlow(ctx, hashToken(callback.State), now)
	if errors.Is(err, ErrInvalidOAuthState) {
		return "", ErrInvalidOAuthState
	}
	if err != nil {
		return "", fmt.Errorf("take OAuth flow: %w", err)
	}
	fail := func(errorCode string, cause error) error {
		return &OAuthError{RedirectURL: withQuery(flow.RedirectTo, "error", errorCode), Code: errorCode, Err: cause}
	}

	if callback.Error != "" {
		return "", fail(OAuthAccessDenied, fmt.Errorf("provider refused: %s", callback.Error))
	}
	provider, found := service.dependencies.OAuthProviders[flow.Provider]
	if !found {
		return "", fail(OAuthServerError, fmt.Errorf("provider %q is no longer configured", flow.Provider))
	}
	profile, err := provider.Exchange(ctx, oauth.CodeExchange{
		Code: callback.Code, CodeVerifier: flow.ProviderCodeVerifier, Nonce: flow.Nonce, RedirectURI: service.callbackURL(), User: callback.User,
	})
	if err != nil {
		return "", fail(OAuthServerError, err)
	}

	user, err := service.userForIdentity(ctx, flow.Provider, profile, now)
	if errors.Is(err, ErrProviderEmailNotVerified) {
		return "", fail(OAuthEmailNotVerified, err)
	}
	if errors.Is(err, ErrSignUpDisabled) {
		return "", fail(OAuthSignUpDisabled, err)
	}
	if err != nil {
		return "", fail(OAuthServerError, err)
	}
	// The provider joins app_metadata now: the code exchange that opens the session does not know it.
	if _, err := service.dependencies.Store.RecordSignIn(ctx, user.ID, flow.Provider, now); err != nil {
		return "", fail(OAuthServerError, fmt.Errorf("record sign-in: %w", err))
	}

	authCode, err := service.randomToken()
	if err != nil {
		return "", fail(OAuthServerError, fmt.Errorf("generate authorization code: %w", err))
	}
	err = service.dependencies.Store.SaveAuthCode(ctx, NewAuthCode{
		Hash:          hashToken(authCode),
		UserID:        user.ID,
		CodeChallenge: flow.CodeChallenge,
		CreatedAt:     now,
		ExpiresAt:     now.Add(authCodeLifetime),
	})
	if err != nil {
		return "", fail(OAuthServerError, fmt.Errorf("save authorization code: %w", err))
	}
	return withQuery(flow.RedirectTo, "code", authCode), nil
}

// ExchangeAuthCode trades an authorization code and the PKCE verifier it was requested with for
// a session. A wrong verifier spends the code, as a guess must not be retried.
func (service *Service) ExchangeAuthCode(ctx context.Context, authCode, codeVerifier string) (SignedIn, error) {
	used, err := service.dependencies.Store.UseAuthCode(ctx, hashToken(authCode), service.dependencies.Now())
	if errors.Is(err, ErrInvalidAuthCode) {
		return SignedIn{}, ErrUnknownAuthCode
	}
	if err != nil {
		return SignedIn{}, fmt.Errorf("use authorization code: %w", err)
	}
	if subtle.ConstantTimeCompare([]byte(s256(codeVerifier)), []byte(used.CodeChallenge)) != 1 {
		return SignedIn{}, ErrCodeVerifierMismatch
	}

	user, err := service.dependencies.Store.FindUserByID(ctx, used.UserID)
	if err != nil {
		return SignedIn{}, fmt.Errorf("find user: %w", err)
	}
	return service.openSession(ctx, user, "", MethodOAuth)
}

// userForIdentity returns the user linked to the provider account, linking or creating one at
// the first sign-in. Only an address the provider verified may reach an existing account, and
// no account is created while sign-up is disabled.
func (service *Service) userForIdentity(ctx context.Context, providerName string, profile oauth.Profile, now time.Time) (User, error) {
	userID, err := service.dependencies.Store.SignInIdentity(ctx, providerName, profile.ID, now)
	if err == nil {
		return service.findUser(ctx, userID)
	}
	if !errors.Is(err, ErrUserNotFound) {
		return User{}, fmt.Errorf("sign in identity: %w", err)
	}

	normalizedEmail, err := normalizeEmail(profile.Email)
	if err != nil || !profile.EmailVerified {
		return User{}, ErrProviderEmailNotVerified
	}
	storedUser, err := service.dependencies.Store.FindUserByEmail(ctx, normalizedEmail)
	var user User
	switch {
	case errors.Is(err, ErrUserNotFound) && service.dependencies.SignUpDisabled:
		return User{}, ErrSignUpDisabled
	case errors.Is(err, ErrUserNotFound):
		user, err = service.createPasswordlessUser(ctx, NewUser{
			Email: normalizedEmail, EmailConfirmedAt: now, Provider: providerName, UserMetadata: profileMetadata(profile),
		})
		if err != nil {
			return User{}, err
		}
	case err != nil:
		return User{}, fmt.Errorf("find user: %w", err)
	default:
		user = storedUser.User
	}
	user, err = service.claimAddress(ctx, user, true, now)
	if err != nil {
		return User{}, err
	}

	err = service.dependencies.Store.LinkIdentity(ctx, NewIdentity{
		UserID: user.ID, Provider: providerName, ProviderUserID: profile.ID, Email: normalizedEmail, SignedInAt: now,
	})
	if err != nil {
		return User{}, fmt.Errorf("link identity: %w", err)
	}
	// A concurrent first sign-in may have linked the account first: its link is the one that holds.
	linkedUserID, err := service.dependencies.Store.SignInIdentity(ctx, providerName, profile.ID, now)
	if err != nil {
		return User{}, fmt.Errorf("sign in linked identity: %w", err)
	}
	return service.findUser(ctx, linkedUserID)
}

// profileMetadata is the user_metadata of an account created by a provider sign-in: the name, as
// full_name, when the provider gives one. Existing accounts keep their metadata.
func profileMetadata(profile oauth.Profile) Metadata {
	if profile.Name == "" {
		return nil
	}
	name, err := json.Marshal(profile.Name)
	if err != nil {
		return nil
	}
	return Metadata{"full_name": name}
}

func (service *Service) findUser(ctx context.Context, userID string) (User, error) {
	user, err := service.dependencies.Store.FindUserByID(ctx, userID)
	if err != nil {
		return User{}, fmt.Errorf("find user: %w", err)
	}
	return user, nil
}

// allowedRedirect returns redirectTo, or SITE_URL when it is empty, provided it matches SITE_URL
// or an additional redirect URL. Anything else could hand codes to another site.
func (service *Service) allowedRedirect(redirectTo string) (string, error) {
	siteURL := service.dependencies.SiteURL
	if redirectTo == "" {
		return siteURL.String(), nil
	}
	target, err := url.Parse(redirectTo)
	if err != nil || target.User != nil || target.Opaque != "" {
		return "", ErrRedirectNotAllowed
	}
	if !service.redirectAllowed(target) {
		return "", ErrRedirectNotAllowed
	}
	return target.String(), nil
}

// redirectAllowed tells whether target matches SITE_URL or an additional redirect URL.
func (service *Service) redirectAllowed(target *url.URL) bool {
	allowedURLs := service.dependencies.AdditionalRedirectURLs
	if service.dependencies.SiteURL != nil {
		allowedURLs = append([]*url.URL{service.dependencies.SiteURL}, allowedURLs...)
	}
	for _, allowed := range allowedURLs {
		if redirectMatches(target, allowed) {
			return true
		}
	}
	return false
}

// redirectMatches tells whether target may receive codes meant for allowed. A web address
// matches by origin: scheme and host. An application scheme (myapp://, com.example.app:/)
// matches when the target starts with the allowed address, compared without the query: the
// operating system hands every address of the scheme to the application that registered it, and
// the application's PKCE verifier keeps an intercepted code useless to another one.
func redirectMatches(target, allowed *url.URL) bool {
	if target.Scheme != allowed.Scheme {
		return false
	}
	if allowed.Scheme == "http" || allowed.Scheme == "https" {
		return target.Host == allowed.Host
	}
	return strings.HasPrefix(target.Host+target.EscapedPath(), allowed.Host+allowed.EscapedPath())
}

// callbackURL is where providers send the browser back, through the gateway.
func (service *Service) callbackURL() string {
	return service.dependencies.PublicURL.JoinPath("auth", "v1", "callback").String()
}

// s256 is the PKCE S256 transform of a verifier.
func s256(verifier string) string {
	sum := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// withQuery returns target with one more query parameter; target was validated when stored.
func withQuery(target, name, value string) string {
	parsed, err := url.Parse(target)
	if err != nil {
		return target
	}
	query := parsed.Query()
	query.Set(name, value)
	parsed.RawQuery = query.Encode()
	return parsed.String()
}
