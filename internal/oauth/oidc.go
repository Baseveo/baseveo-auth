package oauth

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

const (
	// discoveryLifetime is how long a provider's discovery document is reused before it is read
	// again. A failed refresh keeps the previous document, so a provider that is briefly
	// unreachable does not stop sign-ins that it could still complete.
	discoveryLifetime = time.Hour
	// keySetLifetime bounds how long a key that the provider has withdrawn is still trusted.
	keySetLifetime = time.Hour
	// keySetRefetchInterval limits reading the key set again for an unknown key ID, so that
	// forged tokens cannot make the service call the provider at each request.
	keySetRefetchInterval = time.Minute
	// idTokenLeeway absorbs clock differences with the provider.
	idTokenLeeway = time.Minute
)

// idTokenAlgorithms are the signature algorithms accepted for ID tokens: asymmetric only. "none"
// and the HMAC algorithms, keyed with the client secret, are refused.
var idTokenAlgorithms = []string{
	"RS256", "RS384", "RS512",
	"PS256", "PS384", "PS512",
	"ES256", "ES384", "ES512",
	"EdDSA",
}

// OIDCSettings configure a generic OpenID Connect provider.
type OIDCSettings struct {
	// Name identifies the provider in /authorize and in the identities linked to users.
	Name string
	// Issuer is the provider's issuer identifier; the discovery document is read from
	// Issuer/.well-known/openid-configuration and must name the same issuer.
	Issuer      string
	Credentials Credentials
	// Scopes are requested besides openid; email when empty.
	Scopes []string
}

// OIDCProvider signs users in with any OpenID Connect provider, configured by its issuer. The
// account comes from the ID token, checked against the provider's published keys; the userinfo
// endpoint only completes the address when the ID token does not carry it.
type OIDCProvider struct {
	settings OIDCSettings
	scope    string
	client   *http.Client
	now      func() time.Time
	// quirks adapt the protocol to providers that stray from it, such as Apple and Microsoft.
	quirks oidcQuirks

	mutex       sync.Mutex
	discovery   *discoveryDocument
	discoveryAt time.Time
	keys        []jsonWebKey
	keysAt      time.Time
}

// oidcQuirks are a provider's departures from plain OpenID Connect. The zero value is plain
// OpenID Connect.
type oidcQuirks struct {
	// acceptsDocumentIssuer replaces the rule that the discovery document names the configured
	// issuer.
	acceptsDocumentIssuer func(documentIssuer string) bool
	// tokenIssuer gives the issuer that the ID token must carry, instead of the document's.
	tokenIssuer func(documentIssuer string, claims idTokenClaims) (string, error)
	// clientSecret builds the client secret at each code exchange, instead of a fixed one.
	clientSecret func(now time.Time) (string, error)
	// authorizationParameters are added to the authorization URL.
	authorizationParameters url.Values
	// withoutPKCE leaves out the PKCE challenge and verifier, for providers that refuse them.
	withoutPKCE bool
	// profile adjusts the profile read from the ID token.
	profile func(claims idTokenClaims, exchange CodeExchange, profile Profile) (Profile, error)
}

// discoveryDocument holds the fields of OpenID Connect Discovery 1.0 that sign-in uses.
type discoveryDocument struct {
	Issuer                            string   `json:"issuer"`
	AuthorizationEndpoint             string   `json:"authorization_endpoint"`
	TokenEndpoint                     string   `json:"token_endpoint"`
	UserinfoEndpoint                  string   `json:"userinfo_endpoint"`
	JWKSURI                           string   `json:"jwks_uri"`
	TokenEndpointAuthMethodsSupported []string `json:"token_endpoint_auth_methods_supported"`
}

// NewOIDC returns a generic OpenID Connect provider. client should have a timeout; now is the
// clock that ID token expiry is checked against. Nothing is fetched before the first sign-in, so
// the service starts even when the provider is down.
func NewOIDC(settings OIDCSettings, client *http.Client, now func() time.Time) *OIDCProvider {
	scopes := []string{"openid"}
	requested := settings.Scopes
	if len(requested) == 0 {
		requested = []string{"email"}
	}
	for _, scope := range requested {
		if !slices.Contains(scopes, scope) {
			scopes = append(scopes, scope)
		}
	}
	return &OIDCProvider{settings: settings, scope: strings.Join(scopes, " "), client: client, now: now}
}

// Name is the provider's name, as given in its settings.
func (provider *OIDCProvider) Name() string { return provider.settings.Name }

// AuthorizationURL is where the browser goes to sign in at the provider.
func (provider *OIDCProvider) AuthorizationURL(ctx context.Context, authorization AuthorizationRequest) (string, error) {
	if authorization.Nonce == "" {
		return "", fmt.Errorf("%s: an OpenID Connect sign-in needs a nonce", provider.settings.Name)
	}
	discovery, err := provider.discover(ctx)
	if err != nil {
		return "", err
	}
	if provider.quirks.withoutPKCE {
		authorization.CodeChallenge = ""
	}
	providerURL := authorizationURL(discovery.AuthorizationEndpoint, provider.settings.Credentials.ClientID, provider.scope, authorization)
	if len(provider.quirks.authorizationParameters) > 0 {
		providerURL += "&" + provider.quirks.authorizationParameters.Encode()
	}
	return providerURL, nil
}

// Exchange trades the provider's code for tokens and returns the account named by the ID token.
func (provider *OIDCProvider) Exchange(ctx context.Context, exchange CodeExchange) (Profile, error) {
	name := provider.settings.Name
	discovery, err := provider.discover(ctx)
	if err != nil {
		return Profile{}, err
	}

	var token struct {
		AccessToken string `json:"access_token"`
		IDToken     string `json:"id_token"`
		Error       string `json:"error"`
	}
	credentials := provider.settings.Credentials
	if provider.quirks.clientSecret != nil {
		if credentials.ClientSecret, err = provider.quirks.clientSecret(provider.now()); err != nil {
			return Profile{}, fmt.Errorf("build %s client secret: %w", name, err)
		}
	}
	if provider.quirks.withoutPKCE {
		exchange.CodeVerifier = ""
	}
	request := tokenRequest{
		endpoint: discovery.TokenEndpoint, credentials: credentials, exchange: exchange,
		basicAuthentication: usesBasicAuthentication(discovery.TokenEndpointAuthMethodsSupported),
	}
	if err := request.send(ctx, provider.client, &token); err != nil {
		return Profile{}, fmt.Errorf("exchange %s code: %w", name, err)
	}
	if token.Error != "" || token.IDToken == "" {
		return Profile{}, fmt.Errorf("exchange %s code: provider answered %q without an ID token", name, token.Error)
	}

	claims, err := provider.verifyIDToken(ctx, discovery, token.IDToken, exchange.Nonce)
	if err != nil {
		return Profile{}, fmt.Errorf("check %s ID token: %w", name, err)
	}
	profile := Profile{ID: claims.Subject, Email: claims.Email, EmailVerified: bool(claims.EmailVerified), Name: claims.Name}
	if profile.Email == "" && discovery.UserinfoEndpoint != "" && token.AccessToken != "" {
		profile, err = provider.readUserinfo(ctx, discovery.UserinfoEndpoint, token.AccessToken, claims.Subject)
		if err != nil {
			return Profile{}, fmt.Errorf("read %s userinfo: %w", name, err)
		}
		if profile.Name == "" {
			profile.Name = claims.Name
		}
	}
	if provider.quirks.profile != nil {
		if profile, err = provider.quirks.profile(claims, exchange, profile); err != nil {
			return Profile{}, fmt.Errorf("read %s profile: %w", name, err)
		}
	}
	return profile, nil
}

// usesBasicAuthentication follows the provider's token_endpoint_auth_methods_supported, whose
// default is client_secret_basic; client_secret_post is used only when the provider asks for it.
func usesBasicAuthentication(methods []string) bool {
	return len(methods) == 0 || slices.Contains(methods, "client_secret_basic") || !slices.Contains(methods, "client_secret_post")
}

// idTokenClaims are the ID token claims that sign-in reads.
type idTokenClaims struct {
	jwt.RegisteredClaims
	Nonce           string       `json:"nonce"`
	AuthorizedParty string       `json:"azp"`
	Email           string       `json:"email"`
	EmailVerified   flexibleBool `json:"email_verified"`
	Name            string       `json:"name"`
	// TenantID is Microsoft's tenant (directory) of the account.
	TenantID string `json:"tid"`
	// EmailDomainOwnerVerified is Microsoft's optional xms_edov claim: the tenant owns the
	// domain of the address.
	EmailDomainOwnerVerified flexibleBool `json:"xms_edov"`
}

// verifyIDToken applies OpenID Connect Core 1.0 section 3.1.3.7: signature by one of the
// provider's keys, issuer, audience, authorized party, expiry, issue time and nonce.
func (provider *OIDCProvider) verifyIDToken(ctx context.Context, discovery discoveryDocument, rawToken, nonce string) (idTokenClaims, error) {
	clientID := provider.settings.Credentials.ClientID
	// The issuer is checked below, as some providers' issuer depends on the account.
	parser := jwt.NewParser(
		jwt.WithValidMethods(idTokenAlgorithms),
		jwt.WithAudience(clientID),
		jwt.WithExpirationRequired(),
		jwt.WithIssuedAt(),
		jwt.WithLeeway(idTokenLeeway),
		jwt.WithTimeFunc(provider.now),
	)
	var claims idTokenClaims
	_, err := parser.ParseWithClaims(rawToken, &claims, func(token *jwt.Token) (any, error) {
		keyID, _ := token.Header["kid"].(string)
		algorithm, _ := token.Header["alg"].(string)
		return provider.verificationKeys(ctx, discovery, keyID, algorithm)
	})
	if err != nil {
		return idTokenClaims{}, err
	}

	expectedIssuer := discovery.Issuer
	if provider.quirks.tokenIssuer != nil {
		if expectedIssuer, err = provider.quirks.tokenIssuer(discovery.Issuer, claims); err != nil {
			return idTokenClaims{}, err
		}
	}
	if claims.Issuer != expectedIssuer {
		return idTokenClaims{}, fmt.Errorf("issuer %q instead of %q", claims.Issuer, expectedIssuer)
	}
	if claims.Subject == "" {
		return idTokenClaims{}, errors.New("no subject")
	}
	if nonce == "" || subtle.ConstantTimeCompare([]byte(claims.Nonce), []byte(nonce)) != 1 {
		return idTokenClaims{}, errors.New("nonce does not match this sign-in")
	}
	if claims.AuthorizedParty != "" && claims.AuthorizedParty != clientID {
		return idTokenClaims{}, fmt.Errorf("issued to another client (azp %q)", claims.AuthorizedParty)
	}
	if len(claims.Audience) > 1 && claims.AuthorizedParty == "" {
		return idTokenClaims{}, errors.New("several audiences without an authorized party")
	}
	return claims, nil
}

// readUserinfo reads the address from the userinfo endpoint, whose subject must be the ID
// token's (OpenID Connect Core 1.0 section 5.3.4).
func (provider *OIDCProvider) readUserinfo(ctx context.Context, endpoint, accessToken, subject string) (Profile, error) {
	var claims struct {
		Subject       string       `json:"sub"`
		Email         string       `json:"email"`
		EmailVerified flexibleBool `json:"email_verified"`
		Name          string       `json:"name"`
	}
	if err := getJSON(ctx, provider.client, endpoint, accessToken, &claims); err != nil {
		return Profile{}, err
	}
	if claims.Subject != subject {
		return Profile{}, errors.New("subject differs from the ID token's")
	}
	return Profile{ID: subject, Email: claims.Email, EmailVerified: bool(claims.EmailVerified), Name: claims.Name}, nil
}

// discover returns the provider's discovery document, read at the first sign-in and then at most
// once per discoveryLifetime.
func (provider *OIDCProvider) discover(ctx context.Context) (discoveryDocument, error) {
	provider.mutex.Lock()
	defer provider.mutex.Unlock()
	if provider.discovery != nil && provider.now().Sub(provider.discoveryAt) < discoveryLifetime {
		return *provider.discovery, nil
	}

	document, err := provider.fetchDiscovery(ctx)
	if err != nil {
		if provider.discovery != nil {
			return *provider.discovery, nil
		}
		return discoveryDocument{}, fmt.Errorf("discover %s: %w", provider.settings.Name, err)
	}
	provider.discovery, provider.discoveryAt = &document, provider.now()
	return document, nil
}

func (provider *OIDCProvider) fetchDiscovery(ctx context.Context) (discoveryDocument, error) {
	issuer := provider.settings.Issuer
	var document discoveryDocument
	if err := getJSON(ctx, provider.client, strings.TrimSuffix(issuer, "/")+"/.well-known/openid-configuration", "", &document); err != nil {
		return discoveryDocument{}, err
	}
	// OpenID Connect Discovery 1.0 section 4.3: the document must name the issuer it was read for,
	// or a document served elsewhere could choose whose tokens are accepted.
	accepted := document.Issuer == issuer
	if provider.quirks.acceptsDocumentIssuer != nil {
		accepted = provider.quirks.acceptsDocumentIssuer(document.Issuer)
	}
	if !accepted {
		return discoveryDocument{}, fmt.Errorf("the document names issuer %q instead of %q", document.Issuer, issuer)
	}
	endpoints := []struct{ field, value string }{
		{"authorization_endpoint", document.AuthorizationEndpoint},
		{"token_endpoint", document.TokenEndpoint},
		{"jwks_uri", document.JWKSURI},
	}
	if document.UserinfoEndpoint != "" {
		endpoints = append(endpoints, struct{ field, value string }{"userinfo_endpoint", document.UserinfoEndpoint})
	}
	for _, endpoint := range endpoints {
		if !SecureURL(endpoint.value) {
			return discoveryDocument{}, fmt.Errorf("%s must be an https URL, got %q", endpoint.field, endpoint.value)
		}
	}
	return document, nil
}

// verificationKeys returns the provider's keys that may have signed a token with this key ID and
// algorithm. An unknown key ID reads the key set again, as the provider may have rotated its keys.
func (provider *OIDCProvider) verificationKeys(ctx context.Context, discovery discoveryDocument, keyID, algorithm string) (jwt.VerificationKeySet, error) {
	provider.mutex.Lock()
	defer provider.mutex.Unlock()
	now := provider.now()
	stale := provider.keys == nil || now.Sub(provider.keysAt) >= keySetLifetime
	if !stale && len(matchingKeys(provider.keys, keyID, algorithm)) == 0 && now.Sub(provider.keysAt) >= keySetRefetchInterval {
		stale = true
	}
	if stale {
		var keySet struct {
			Keys []json.RawMessage `json:"keys"`
		}
		if err := getJSON(ctx, provider.client, discovery.JWKSURI, "", &keySet); err != nil {
			if provider.keys == nil {
				return jwt.VerificationKeySet{}, fmt.Errorf("read key set: %w", err)
			}
		} else {
			provider.keys, provider.keysAt = parseKeySet(keySet.Keys), now
		}
	}

	keys := matchingKeys(provider.keys, keyID, algorithm)
	if len(keys) == 0 {
		return jwt.VerificationKeySet{}, fmt.Errorf("no signing key with ID %q for %s", keyID, algorithm)
	}
	return jwt.VerificationKeySet{Keys: keys}, nil
}

// SecureURL tells whether rawURL is an absolute https URL, or an http URL on the loopback
// interface for a provider run locally during development.
func SecureURL(rawURL string) bool {
	parsed, err := url.Parse(rawURL)
	if err != nil || parsed.Host == "" || parsed.User != nil || parsed.Fragment != "" {
		return false
	}
	switch parsed.Scheme {
	case "https":
		return true
	case "http":
		host := parsed.Hostname()
		if host == "localhost" {
			return true
		}
		ip := net.ParseIP(host)
		return ip != nil && ip.IsLoopback()
	default:
		return false
	}
}

// flexibleBool reads a JSON boolean, or the strings "true" and "false" that some providers send
// for email_verified.
type flexibleBool bool

func (value *flexibleBool) UnmarshalJSON(data []byte) error {
	switch string(data) {
	case "true", `"true"`:
		*value = true
	case "false", `"false"`, "null":
		*value = false
	default:
		return fmt.Errorf("expected a boolean, got %s", data)
	}
	return nil
}
