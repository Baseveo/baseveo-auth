// Package oauth talks to OAuth providers: it builds their authorization URLs, exchanges their
// codes for access tokens and reads the signed-in account's profile. It uses only the standard
// library, so that adding sign-in providers adds no dependency.
package oauth

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// maximumResponseBytes caps what is read from a provider: profiles and tokens are small.
const maximumResponseBytes = 1 << 20

// NewHTTPClient returns the client the providers share. It requires TLS 1.3 (decision 0015);
// the key exchanges are left to Go's default, which already prefers the hybrid post-quantum ones.
func NewHTTPClient(timeout time.Duration) *http.Client {
	// A clone keeps the default transport's proxy, connection pooling and dial timeouts.
	transport := http.DefaultTransport.(*http.Transport).Clone() //nolint:forcetypeassert // always an *http.Transport unless a program replaces it, which this one does not
	transport.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS13}
	return &http.Client{Timeout: timeout, Transport: transport}
}

// Profile is what a provider says about the account that signed in.
type Profile struct {
	// ID is the provider's stable identifier for the account; emails can change, IDs do not.
	ID            string
	Email         string
	EmailVerified bool
}

// Credentials identify Baseveo as an OAuth client of a provider.
type Credentials struct {
	ClientID     string
	ClientSecret string
}

// Endpoints are a provider's URLs; tests point them at fakes.
type Endpoints struct {
	Authorization string
	Token         string
	Profile       string
	// Emails lists the account's addresses, for providers whose profile may omit the address.
	Emails string
}

// Provider signs users in with one OAuth provider.
type Provider struct {
	name        string
	credentials Credentials
	endpoints   Endpoints
	scope       string
	client      *http.Client
	readProfile func(ctx context.Context, provider *Provider, accessToken string) (Profile, error)
}

// GoogleEndpoints are Google's OpenID Connect URLs.
var GoogleEndpoints = Endpoints{ //nolint:gosec // G101: the Token field holds a public endpoint URL, not a credential
	Authorization: "https://accounts.google.com/o/oauth2/v2/auth",
	Token:         "https://oauth2.googleapis.com/token",
	Profile:       "https://openidconnect.googleapis.com/v1/userinfo",
}

// GitHubEndpoints are GitHub's OAuth app URLs.
var GitHubEndpoints = Endpoints{ //nolint:gosec // G101: the Token field holds a public endpoint URL, not a credential
	Authorization: "https://github.com/login/oauth/authorize",
	Token:         "https://github.com/login/oauth/access_token",
	Profile:       "https://api.github.com/user",
	Emails:        "https://api.github.com/user/emails",
}

// NewGoogle returns the Google provider. client should have a timeout.
func NewGoogle(credentials Credentials, endpoints Endpoints, client *http.Client) *Provider {
	return &Provider{
		name: "google", credentials: credentials, endpoints: endpoints, client: client,
		scope: "openid email", readProfile: readGoogleProfile,
	}
}

// NewGitHub returns the GitHub provider. client should have a timeout.
func NewGitHub(credentials Credentials, endpoints Endpoints, client *http.Client) *Provider {
	return &Provider{
		name: "github", credentials: credentials, endpoints: endpoints, client: client,
		scope: "read:user user:email", readProfile: readGitHubProfile,
	}
}

// AuthorizationURL is where the browser goes to sign in at the provider. codeChallenge is our
// own PKCE challenge towards the provider.
func (provider *Provider) AuthorizationURL(state, codeChallenge, redirectURI string) string {
	query := url.Values{
		"client_id":             {provider.credentials.ClientID},
		"redirect_uri":          {redirectURI},
		"response_type":         {"code"},
		"scope":                 {provider.scope},
		"state":                 {state},
		"code_challenge":        {codeChallenge},
		"code_challenge_method": {"S256"},
	}
	return provider.endpoints.Authorization + "?" + query.Encode()
}

// Exchange trades the provider's code for an access token and reads the account's profile.
func (provider *Provider) Exchange(ctx context.Context, code, codeVerifier, redirectURI string) (Profile, error) {
	form := url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {code},
		"redirect_uri":  {redirectURI},
		"client_id":     {provider.credentials.ClientID},
		"client_secret": {provider.credentials.ClientSecret},
		"code_verifier": {codeVerifier},
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, provider.endpoints.Token, strings.NewReader(form.Encode()))
	if err != nil {
		return Profile{}, fmt.Errorf("build %s token request: %w", provider.name, err)
	}
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	var token struct {
		AccessToken string `json:"access_token"`
		// GitHub answers 200 with an error field when the code is wrong.
		Error string `json:"error"`
	}
	if err := provider.send(request, &token); err != nil {
		return Profile{}, fmt.Errorf("exchange %s code: %w", provider.name, err)
	}
	if token.Error != "" || token.AccessToken == "" {
		return Profile{}, fmt.Errorf("exchange %s code: provider answered %q without an access token", provider.name, token.Error)
	}

	profile, err := provider.readProfile(ctx, provider, token.AccessToken)
	if err != nil {
		return Profile{}, fmt.Errorf("read %s profile: %w", provider.name, err)
	}
	if profile.ID == "" {
		return Profile{}, fmt.Errorf("read %s profile: no account ID", provider.name)
	}
	return profile, nil
}

func readGoogleProfile(ctx context.Context, provider *Provider, accessToken string) (Profile, error) {
	var claims struct {
		Subject       string `json:"sub"`
		Email         string `json:"email"`
		EmailVerified bool   `json:"email_verified"`
	}
	if err := provider.get(ctx, provider.endpoints.Profile, accessToken, &claims); err != nil {
		return Profile{}, err
	}
	return Profile{ID: claims.Subject, Email: claims.Email, EmailVerified: claims.EmailVerified}, nil
}

// readGitHubProfile takes the primary address from the emails endpoint: the profile shows only
// a public address, and does not say whether GitHub verified it.
func readGitHubProfile(ctx context.Context, provider *Provider, accessToken string) (Profile, error) {
	var user struct {
		ID int64 `json:"id"`
	}
	if err := provider.get(ctx, provider.endpoints.Profile, accessToken, &user); err != nil {
		return Profile{}, err
	}
	var emails []struct {
		Email    string `json:"email"`
		Primary  bool   `json:"primary"`
		Verified bool   `json:"verified"`
	}
	if err := provider.get(ctx, provider.endpoints.Emails, accessToken, &emails); err != nil {
		return Profile{}, err
	}

	profile := Profile{}
	if user.ID != 0 {
		profile.ID = strconv.FormatInt(user.ID, 10)
	}
	for _, email := range emails {
		if email.Primary {
			profile.Email, profile.EmailVerified = email.Email, email.Verified
		}
	}
	return profile, nil
}

func (provider *Provider) get(ctx context.Context, endpoint, accessToken string, target any) error {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return fmt.Errorf("build request: %w", err)
	}
	request.Header.Set("Authorization", "Bearer "+accessToken)
	return provider.send(request, target)
}

// send runs the request and decodes a JSON answer. GitHub refuses API calls without a User-Agent.
func (provider *Provider) send(request *http.Request, target any) error {
	request.Header.Set("Accept", "application/json")
	request.Header.Set("User-Agent", "baseveo-auth")
	response, err := provider.client.Do(request)
	if err != nil {
		return fmt.Errorf("call %s: %w", request.URL.Host, err)
	}
	body, readErr := io.ReadAll(io.LimitReader(response.Body, maximumResponseBytes))
	if closeErr := response.Body.Close(); closeErr != nil {
		return fmt.Errorf("close %s response: %w", request.URL.Host, closeErr)
	}
	if readErr != nil {
		return fmt.Errorf("read %s response: %w", request.URL.Host, readErr)
	}
	if response.StatusCode < 200 || response.StatusCode > 299 {
		return fmt.Errorf("%s answered %d", request.URL.Host, response.StatusCode)
	}
	if err := json.Unmarshal(body, target); err != nil {
		return errors.Join(fmt.Errorf("decode %s response", request.URL.Host), err)
	}
	return nil
}
