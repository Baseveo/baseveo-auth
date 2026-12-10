// Package oauth talks to OAuth providers: it builds their authorization URLs, exchanges their
// codes for access tokens and reads the signed-in account's profile. Besides the standard library
// it only uses golang-jwt, which the service already needs, to check OpenID Connect ID tokens, so
// that adding sign-in providers adds no dependency.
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
	// Name is the account's full name, when the provider gives it.
	Name string
}

// Credentials identify Baseveo as an OAuth client of a provider.
type Credentials struct {
	ClientID     string
	ClientSecret string
}

// AuthorizationRequest is what the authorization URL carries to the provider.
type AuthorizationRequest struct {
	State string
	// CodeChallenge is our own PKCE challenge towards the provider.
	CodeChallenge string
	// Nonce binds the OpenID Connect ID token to this sign-in; plain OAuth providers ignore it.
	Nonce       string
	RedirectURI string
}

// CodeExchange is what the service knows when the provider sends the browser back.
type CodeExchange struct {
	Code         string
	CodeVerifier string
	// Nonce is the one sent in the AuthorizationRequest of the same sign-in.
	Nonce       string
	RedirectURI string
	// User is the user parameter that Apple posts to the callback at the first sign-in: JSON
	// with the name, which the ID token never carries. Nothing vouches for it.
	User string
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

// AuthorizationURL is where the browser goes to sign in at the provider.
func (provider *Provider) AuthorizationURL(_ context.Context, authorization AuthorizationRequest) (string, error) {
	return authorizationURL(provider.endpoints.Authorization, provider.credentials.ClientID, provider.scope, authorization), nil
}

// authorizationURL adds the authorization code request with PKCE to endpoint. The nonce is sent
// only when there is one.
func authorizationURL(endpoint, clientID, scope string, authorization AuthorizationRequest) string {
	query := url.Values{
		"client_id":     {clientID},
		"redirect_uri":  {authorization.RedirectURI},
		"response_type": {"code"},
		"scope":         {scope},
		"state":         {authorization.State},
	}
	if authorization.CodeChallenge != "" {
		query.Set("code_challenge", authorization.CodeChallenge)
		query.Set("code_challenge_method", "S256")
	}
	if authorization.Nonce != "" {
		query.Set("nonce", authorization.Nonce)
	}
	separator := "?"
	if strings.Contains(endpoint, "?") {
		separator = "&"
	}
	return endpoint + separator + query.Encode()
}

// Exchange trades the provider's code for an access token and reads the account's profile.
func (provider *Provider) Exchange(ctx context.Context, exchange CodeExchange) (Profile, error) {
	var token struct {
		AccessToken string `json:"access_token"`
		// GitHub answers 200 with an error field when the code is wrong.
		Error string `json:"error"`
	}
	request := tokenRequest{endpoint: provider.endpoints.Token, credentials: provider.credentials, exchange: exchange}
	if err := request.send(ctx, provider.client, &token); err != nil {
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
	return getJSON(ctx, provider.client, endpoint, accessToken, target)
}

// tokenRequest is the authorization code grant sent to a token endpoint.
type tokenRequest struct {
	endpoint    string
	credentials Credentials
	exchange    CodeExchange
	// basicAuthentication sends the client credentials in the Authorization header
	// (client_secret_basic) rather than in the form (client_secret_post).
	basicAuthentication bool
}

func (token tokenRequest) send(ctx context.Context, client *http.Client, target any) error {
	form := url.Values{
		"grant_type":   {"authorization_code"},
		"code":         {token.exchange.Code},
		"redirect_uri": {token.exchange.RedirectURI},
		"client_id":    {token.credentials.ClientID},
	}
	if token.exchange.CodeVerifier != "" {
		form.Set("code_verifier", token.exchange.CodeVerifier)
	}
	if !token.basicAuthentication {
		form.Set("client_secret", token.credentials.ClientSecret)
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, token.endpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return fmt.Errorf("build token request: %w", err)
	}
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if token.basicAuthentication {
		// RFC 6749 section 2.3.1: both parts are form-encoded before going into the header.
		request.SetBasicAuth(url.QueryEscape(token.credentials.ClientID), url.QueryEscape(token.credentials.ClientSecret))
	}
	return send(client, request, target)
}

// getJSON reads a JSON document, with the access token when there is one.
func getJSON(ctx context.Context, client *http.Client, endpoint, accessToken string, target any) error {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return fmt.Errorf("build request: %w", err)
	}
	if accessToken != "" {
		request.Header.Set("Authorization", "Bearer "+accessToken)
	}
	return send(client, request, target)
}

// send runs the request and decodes a JSON answer. GitHub refuses API calls without a User-Agent.
func send(client *http.Client, request *http.Request, target any) error {
	request.Header.Set("Accept", "application/json")
	request.Header.Set("User-Agent", "baseveo-auth")
	response, err := client.Do(request)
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
