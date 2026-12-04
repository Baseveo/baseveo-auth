// Package accesstoken issues and verifies the short-lived JWTs that the other Baseforge
// services trust to identify the caller.
package accesstoken

import (
	"errors"
	"fmt"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

const (
	// Audience marks tokens issued to signed-in users, as opposed to service keys.
	Audience = "authenticated"
	// Role is the Postgres role that rest and storage switch to for signed-in users.
	Role = "authenticated"
)

// ErrInvalidToken is returned for any token that is malformed, forged, expired or foreign.
var ErrInvalidToken = errors.New("invalid access token")

// Subject identifies who a token is issued to.
type Subject struct {
	UserID    string
	Email     string
	SessionID string
}

// Token is a signed access token and the moment it stops being accepted.
type Token struct {
	Value     string
	ExpiresAt time.Time
}

// Claims are the JWT claims Baseforge services read. Subject holds the user ID.
type Claims struct {
	Email     string `json:"email"`
	Role      string `json:"role"`
	SessionID string `json:"session_id"`
	jwt.RegisteredClaims
}

// Issuer signs and verifies access tokens with a secret shared by every Baseforge service.
type Issuer struct {
	secret   []byte
	issuer   string
	lifetime time.Duration
	now      func() time.Time
}

// NewIssuer returns an issuer whose tokens last for lifetime. now is time.Now in production.
func NewIssuer(secret []byte, issuer string, lifetime time.Duration, now func() time.Time) *Issuer {
	return &Issuer{secret: secret, issuer: issuer, lifetime: lifetime, now: now}
}

// Issue signs a new access token for subject.
func (issuer *Issuer) Issue(subject Subject) (Token, error) {
	// JWT dates have a one-second precision; truncating keeps ExpiresAt equal to the exp claim.
	issuedAt := issuer.now().Truncate(time.Second)
	expiresAt := issuedAt.Add(issuer.lifetime)

	claims := Claims{
		Email:     subject.Email,
		Role:      Role,
		SessionID: subject.SessionID,
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer:    issuer.issuer,
			Subject:   subject.UserID,
			Audience:  jwt.ClaimStrings{Audience},
			IssuedAt:  jwt.NewNumericDate(issuedAt),
			ExpiresAt: jwt.NewNumericDate(expiresAt),
		},
	}

	value, err := jwt.NewWithClaims(jwt.SigningMethodHS256, claims).SignedString(issuer.secret)
	if err != nil {
		return Token{}, fmt.Errorf("sign access token: %w", err)
	}
	return Token{Value: value, ExpiresAt: expiresAt}, nil
}

// Verify checks the token's signature, algorithm, issuer, audience and expiry, and returns its claims.
func (issuer *Issuer) Verify(value string) (Claims, error) {
	var claims Claims
	_, err := jwt.ParseWithClaims(value, &claims,
		func(*jwt.Token) (any, error) { return issuer.secret, nil },
		// Pinning the algorithm blocks "alg: none" and algorithm-confusion attacks.
		jwt.WithValidMethods([]string{jwt.SigningMethodHS256.Alg()}),
		jwt.WithIssuer(issuer.issuer),
		jwt.WithAudience(Audience),
		jwt.WithExpirationRequired(),
		jwt.WithTimeFunc(issuer.now),
	)
	if err != nil {
		return Claims{}, fmt.Errorf("%w: %w", ErrInvalidToken, err)
	}
	if claims.Subject == "" || claims.SessionID == "" {
		return Claims{}, fmt.Errorf("%w: missing subject or session", ErrInvalidToken)
	}
	return claims, nil
}
