// Package accesstoken issues and verifies the short-lived JWTs that the other Baseveo
// services trust to identify the caller. The signature itself lives in baseveo-go, shared
// with the services that verify tokens.
package accesstoken

import (
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/golang-jwt/jwt/v5"

	basetoken "github.com/baseveo/baseveo-go/accesstoken"
)

const (
	// Audience marks tokens issued to signed-in users, as opposed to service keys.
	Audience = basetoken.Audience
	// RealtimeAudience marks the tokens that only realtime accepts. Every service that expects
	// Audience refuses them.
	RealtimeAudience = "baseveo-realtime"
	// Role is the Postgres role that rest and storage switch to for signed-in users.
	Role = "authenticated"
)

// ErrInvalidToken is returned for any token that is malformed, forged, expired or foreign.
var ErrInvalidToken = errors.New("invalid access token")

// ErrTokenExpired is returned for a genuine token whose lifetime is over, so that clients know
// to refresh their session rather than sign in again. It wraps ErrInvalidToken. The signature
// is checked first: a forged token never gets this error.
var ErrTokenExpired = fmt.Errorf("%w: expired", ErrInvalidToken)

// Subject identifies who a token is issued to.
type Subject struct {
	UserID       string
	Email        string
	SessionID    string
	UserMetadata map[string]json.RawMessage
	AppMetadata  map[string]json.RawMessage
	// AAL is the session's assurance level, aal1 or aal2.
	AAL string
	// Methods are the ways the user authenticated in the session, oldest first.
	Methods     []Method
	IsAnonymous bool
}

// Method is an entry of the amr claim: how the user authenticated, and when, in Unix seconds.
type Method struct {
	Method    string `json:"method"`
	Timestamp int64  `json:"timestamp"`
}

// Token is a signed access token and the moment it stops being accepted.
type Token struct {
	Value     string
	ExpiresAt time.Time
}

// Claims are the JWT claims Baseveo services read. Subject holds the user ID.
type Claims struct {
	Email     string `json:"email"`
	Role      string `json:"role"`
	SessionID string `json:"session_id"`
	// CredentialID names the credential of a server-rendered application's request. It is not a
	// secret. Access tokens have none; realtime tokens do.
	CredentialID string `json:"credential_id,omitempty"`
	// UserMetadata is written by the user, AppMetadata by service_role only.
	UserMetadata map[string]json.RawMessage `json:"user_metadata"`
	AppMetadata  map[string]json.RawMessage `json:"app_metadata"`
	// AAL is empty in tokens issued before second factors existed, which count as aal1.
	AAL         string   `json:"aal,omitempty"`
	AMR         []Method `json:"amr,omitempty"`
	IsAnonymous bool     `json:"is_anonymous"`
	jwt.RegisteredClaims
}

// Issuer signs access tokens with a hybrid Ed25519 + ML-DSA-65 key and verifies them against
// every accepted public key.
type Issuer struct {
	key        *basetoken.PrivateKey
	publicKeys []*basetoken.PublicKey
	verifier   *basetoken.Verifier
	issuer     string
	lifetime   time.Duration
	now        func() time.Time
}

// NewIssuer returns an issuer that signs with key and whose tokens last for lifetime. otherKeys
// are public keys still accepted, such as the previous key during a rotation; listing the
// signing key's own public key there too is harmless. now is time.Now in production.
func NewIssuer(key *basetoken.PrivateKey, otherKeys []*basetoken.PublicKey, issuer string, lifetime time.Duration, now func() time.Time) (*Issuer, error) {
	publicKeys := []*basetoken.PublicKey{key.Public()}
	for _, other := range otherKeys {
		if other.ID() != key.ID() {
			publicKeys = append(publicKeys, other)
			continue
		}
		// The same ID with other material would let tokens of an unknown key pass for ours.
		if other.Encode() != key.Public().Encode() {
			return nil, fmt.Errorf("%w: a public key uses the signing key's ID %q", basetoken.ErrInvalidKey, key.ID())
		}
	}
	verifier, err := basetoken.NewVerifier(publicKeys, issuer, now)
	if err != nil {
		return nil, fmt.Errorf("create access token verifier: %w", err)
	}
	return &Issuer{key: key, publicKeys: publicKeys, verifier: verifier, issuer: issuer, lifetime: lifetime, now: now}, nil
}

// PublicKeys returns the accepted public keys, the signing key's first.
func (issuer *Issuer) PublicKeys() []*basetoken.PublicKey {
	return issuer.publicKeys
}

// Issue signs a new access token for subject.
func (issuer *Issuer) Issue(subject Subject) (Token, error) {
	// JWT dates have a one-second precision; truncating keeps ExpiresAt equal to the exp claim.
	issuedAt := issuer.now().Truncate(time.Second)
	expiresAt := issuedAt.Add(issuer.lifetime)

	value, err := basetoken.Sign(issuer.Claims(subject, issuedAt, expiresAt), issuer.key)
	if err != nil {
		return Token{}, err
	}
	return Token{Value: value, ExpiresAt: expiresAt}, nil
}

// IssueForRealtime signs claims, those of a checked session, for realtime only.
func (issuer *Issuer) IssueForRealtime(claims Claims, expiresAt time.Time) (Token, error) {
	claims.Audience = jwt.ClaimStrings{RealtimeAudience}
	return issuer.issueUntil(claims, expiresAt)
}

// IssueForFunction signs claims, those of a checked session, as an access token. It names no
// credential: it is not the session, and nothing takes it for one.
func (issuer *Issuer) IssueForFunction(claims Claims, expiresAt time.Time) (Token, error) {
	claims.CredentialID = ""
	return issuer.issueUntil(claims, expiresAt)
}

func (issuer *Issuer) issueUntil(claims Claims, expiresAt time.Time) (Token, error) {
	expiresAt = expiresAt.Truncate(time.Second)
	claims.IssuedAt = jwt.NewNumericDate(issuer.now().Truncate(time.Second))
	claims.ExpiresAt = jwt.NewNumericDate(expiresAt)
	value, err := basetoken.Sign(claims, issuer.key)
	if err != nil {
		return Token{}, err
	}
	return Token{Value: value, ExpiresAt: expiresAt}, nil
}

// Claims gives the claims of a token for subject. The gateway gets them as they are for a session
// without tokens, so that policies read the same claims either way.
func (issuer *Issuer) Claims(subject Subject, issuedAt, expiresAt time.Time) Claims {
	return Claims{
		Email:        subject.Email,
		Role:         Role,
		SessionID:    subject.SessionID,
		UserMetadata: emptyIfNil(subject.UserMetadata),
		AppMetadata:  emptyIfNil(subject.AppMetadata),
		AAL:          subject.AAL,
		AMR:          subject.Methods,
		IsAnonymous:  subject.IsAnonymous,
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer:    issuer.issuer,
			Subject:   subject.UserID,
			Audience:  jwt.ClaimStrings{Audience},
			IssuedAt:  jwt.NewNumericDate(issuedAt),
			ExpiresAt: jwt.NewNumericDate(expiresAt),
		},
	}
}

// Verify checks the token's algorithm, key, signatures, issuer, audience, expiry and subject,
// requires a session, and returns its claims.
func (issuer *Issuer) Verify(value string) (Claims, error) {
	var claims Claims
	if err := issuer.verifier.Verify(value, &claims); err != nil {
		if errors.Is(err, jwt.ErrTokenExpired) {
			return Claims{}, fmt.Errorf("%w: %w", ErrTokenExpired, err)
		}
		return Claims{}, fmt.Errorf("%w: %w", ErrInvalidToken, err)
	}
	if claims.SessionID == "" {
		return Claims{}, fmt.Errorf("%w: missing session", ErrInvalidToken)
	}
	return claims, nil
}

// emptyIfNil keeps both metadata claims objects, so that readers never meet null.
func emptyIfNil(metadata map[string]json.RawMessage) map[string]json.RawMessage {
	if metadata == nil {
		return map[string]json.RawMessage{}
	}
	return metadata
}
