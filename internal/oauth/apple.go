package oauth

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/golang-jwt/jwt/v5"
)

const (
	// AppleIssuer is Sign in with Apple's issuer, whose discovery document gives its endpoints.
	AppleIssuer = "https://appleid.apple.com"
	// appleClientSecretLifetime is short: a client secret is built for each code exchange. Apple
	// accepts up to six months.
	appleClientSecretLifetime = 5 * time.Minute
	// maximumNameRunes bounds the name that the browser relays from Apple, which nothing signs.
	maximumNameRunes = 200
)

// AppleSettings configure Sign in with Apple.
type AppleSettings struct {
	// ClientID is the Services ID, such as com.example.web.
	ClientID string
	// TeamID is the 10-character Apple Developer team ID.
	TeamID string
	// KeyID is the 10-character ID of the Sign in with Apple private key.
	KeyID string
	// PrivateKey signs the client secrets; ParseApplePrivateKey reads the .p8 file Apple gives.
	PrivateKey *ecdsa.PrivateKey
}

// NewApple returns the Apple provider: OpenID Connect, with a client secret that is a JWT signed
// with the team's key, the browser's return as a form POST (Apple's rule when the name or the
// address is requested), no PKCE (which Apple does not document), and the name that Apple posts
// to the callback at the first sign-in only.
func NewApple(settings AppleSettings, client *http.Client, now func() time.Time) *OIDCProvider {
	provider := NewOIDC(OIDCSettings{
		Name:        "apple",
		Issuer:      AppleIssuer,
		Credentials: Credentials{ClientID: settings.ClientID},
		Scopes:      []string{"name", "email"},
	}, client, now)
	provider.quirks = oidcQuirks{
		clientSecret: func(now time.Time) (string, error) {
			return appleClientSecret(settings, now)
		},
		authorizationParameters: url.Values{"response_mode": {"form_post"}},
		withoutPKCE:             true,
		profile: func(_ idTokenClaims, exchange CodeExchange, profile Profile) (Profile, error) {
			profile.Name = appleName(exchange.User)
			return profile, nil
		},
	}
	return provider
}

// appleClientSecret is the JWT that stands for the client secret at Apple's token endpoint.
func appleClientSecret(settings AppleSettings, now time.Time) (string, error) {
	token := jwt.NewWithClaims(jwt.SigningMethodES256, jwt.RegisteredClaims{
		Issuer:    settings.TeamID,
		Subject:   settings.ClientID,
		Audience:  jwt.ClaimStrings{AppleIssuer},
		IssuedAt:  jwt.NewNumericDate(now),
		ExpiresAt: jwt.NewNumericDate(now.Add(appleClientSecretLifetime)),
	})
	token.Header["kid"] = settings.KeyID
	secret, err := token.SignedString(settings.PrivateKey)
	if err != nil {
		return "", fmt.Errorf("sign: %w", err)
	}
	return secret, nil
}

// appleName reads the full name from the user parameter that Apple posts at the first sign-in.
// It is empty at later sign-ins, or when the parameter cannot be read: the name is a courtesy,
// never a reason to fail a sign-in.
func appleName(user string) string {
	if user == "" {
		return ""
	}
	var fields struct {
		Name struct {
			FirstName string `json:"firstName"`
			LastName  string `json:"lastName"`
		} `json:"name"`
	}
	if err := json.Unmarshal([]byte(user), &fields); err != nil {
		return ""
	}
	name := strings.TrimSpace(strings.TrimSpace(fields.Name.FirstName) + " " + strings.TrimSpace(fields.Name.LastName))
	if utf8.RuneCountInString(name) > maximumNameRunes {
		return ""
	}
	return name
}

// ParseApplePrivateKey reads the Sign in with Apple private key: the PEM content of the .p8 file
// that Apple gives, a PKCS #8 P-256 key. Escaped line breaks (\n), as some environment files
// hold them, are accepted.
func ParseApplePrivateKey(encoded string) (*ecdsa.PrivateKey, error) {
	encoded = strings.ReplaceAll(encoded, `\n`, "\n")
	block, _ := pem.Decode([]byte(encoded))
	if block == nil || block.Type != "PRIVATE KEY" {
		return nil, errors.New("expected the PEM content of the .p8 file, starting with -----BEGIN PRIVATE KEY-----")
	}
	key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("read the private key: %w", err)
	}
	ecdsaKey, isECDSA := key.(*ecdsa.PrivateKey)
	if !isECDSA || ecdsaKey.Curve != elliptic.P256() {
		return nil, errors.New("expected a P-256 key, as Apple gives for Sign in with Apple")
	}
	return ecdsaKey, nil
}
