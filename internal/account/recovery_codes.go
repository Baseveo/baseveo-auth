package account

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/baseveo/baseveo-auth/internal/encryption"
)

// Recovery codes let a user who lost the device of their second factor reach aal2 once per code.
const (
	// recoveryCodeCount is how many codes a user gets at a time.
	recoveryCodeCount = 10
	// recoveryCodeLength is counted in characters of recoveryCodeAlphabet: 10 of 32 symbols carry
	// 50 bits, so 10 valid codes leave one chance in 10^14 per guess.
	recoveryCodeLength = 10
	// recoveryCodeAlphabet is Crockford's base32, lowercase: no i, l, o or u to misread.
	recoveryCodeAlphabet = "0123456789abcdefghjkmnpqrstvwxyz"
)

// Errors of recovery codes.
var (
	ErrNoVerifiedFactor = errors.New("recovery codes need a verified factor first")
	// ErrWrongRecoveryCode is the refusal of a code that is not one of the user's unused codes.
	ErrWrongRecoveryCode = &ReasonError{
		Kind: ErrMFAVerificationFailed, Reason: "invalid_code", Message: "wrong or already used recovery code",
	}
)

// RecoveryCodes describes a user's recovery codes without revealing them.
type RecoveryCodes struct {
	// Remaining counts the codes not used yet.
	Remaining int
	// CreatedAt is when the codes were generated, zero if the user has none.
	CreatedAt time.Time
}

// RecoveryCodeStore persists the digests of recovery codes.
type RecoveryCodeStore interface {
	// ReplaceRecoveryCodes removes the user's codes and stores digests, made under the key
	// keyID, instead, or returns ErrNoVerifiedFactor if the user has no verified factor.
	ReplaceRecoveryCodes(ctx context.Context, userID, keyID string, digests [][]byte, createdAt time.Time) error
	// DescribeRecoveryCodes counts the user's unused codes.
	DescribeRecoveryCodes(ctx context.Context, userID string) (RecoveryCodes, error)
	// UseRecoveryCode marks the user's unused code matching one of candidates (its digest under
	// the key that stored it) used and clears the user's
	// wrong codes, or counts a wrong code for the user and returns ErrWrongRecoveryCode. Two
	// concurrent uses of one code cannot both succeed. When the user already has limit.Maximum
	// wrong codes within limit.Window, it gives a *AttemptLimitError instead and counts
	// nothing.
	UseRecoveryCode(ctx context.Context, userID string, candidates []encryption.KeyedDigest, at time.Time, limit FailureLimit) error
}

// GenerateRecoveryCodes draws new recovery codes for the caller, replacing the previous ones, and
// returns them, shown once. The caller needs a verified factor, and an aal2 session.
func (service *Service) GenerateRecoveryCodes(ctx context.Context, caller Caller) ([]string, error) {
	if !service.MFAEnabled() {
		return nil, ErrMFADisabled
	}
	user, err := service.findActiveUser(ctx, caller.UserID)
	if err != nil {
		return nil, err
	}
	if !user.hasVerifiedFactor() {
		return nil, ErrNoVerifiedFactor
	}
	if err := requireAAL2(caller, user); err != nil {
		return nil, err
	}

	keyID := ""
	codes := make([]string, 0, recoveryCodeCount)
	digests := make([][]byte, 0, recoveryCodeCount)
	drawn := make(map[string]bool, recoveryCodeCount)
	// A repeated draw is skipped; twice the codes needed is far more than a working source needs.
	for draws := 0; len(codes) < recoveryCodeCount; draws++ {
		if draws == 2*recoveryCodeCount {
			return nil, errors.New("draw recovery codes: the random source repeats itself")
		}
		code, err := drawRecoveryCode(service.dependencies.Random)
		if err != nil {
			return nil, fmt.Errorf("draw recovery code: %w", err)
		}
		if drawn[code] {
			continue
		}
		drawn[code] = true
		codes = append(codes, code[:recoveryCodeLength/2]+"-"+code[recoveryCodeLength/2:])
		digest := service.dependencies.FactorKey.Digest(recoveryCodeMessage(user.ID, code))
		keyID = digest.KeyID
		digests = append(digests, digest.Digest)
	}
	err = service.dependencies.Store.ReplaceRecoveryCodes(ctx, user.ID, keyID, digests, service.dependencies.Now())
	if errors.Is(err, ErrNoVerifiedFactor) {
		return nil, err
	}
	if err != nil {
		return nil, fmt.Errorf("replace recovery codes: %w", err)
	}
	return codes, nil
}

// DescribeRecoveryCodes tells the caller how many recovery codes they have left.
func (service *Service) DescribeRecoveryCodes(ctx context.Context, caller Caller) (RecoveryCodes, error) {
	if !service.MFAEnabled() {
		return RecoveryCodes{}, ErrMFADisabled
	}
	if _, err := service.findActiveUser(ctx, caller.UserID); err != nil {
		return RecoveryCodes{}, err
	}
	codes, err := service.dependencies.Store.DescribeRecoveryCodes(ctx, caller.UserID)
	if err != nil {
		return RecoveryCodes{}, fmt.Errorf("describe recovery codes: %w", err)
	}
	return codes, nil
}

// VerifyRecoveryCode uses up one of the caller's recovery codes in place of a code of their
// second factor: like VerifyFactor, it raises the caller's session to aal2 and returns new tokens.
func (service *Service) VerifyRecoveryCode(ctx context.Context, caller Caller, code string) (SignedIn, error) {
	if !service.MFAEnabled() {
		return SignedIn{}, ErrMFADisabled
	}
	normalized, valid := normalizeRecoveryCode(code)
	if !valid {
		return SignedIn{}, ErrWrongRecoveryCode
	}
	now := service.dependencies.Now()
	candidates := service.dependencies.FactorKey.Digests(recoveryCodeMessage(caller.UserID, normalized))
	err := service.dependencies.Store.UseRecoveryCode(ctx, caller.UserID, candidates, now, factorFailureLimit)
	if errors.Is(err, ErrMFAVerificationFailed) || errors.Is(err, ErrTooManyFactorAttempts) {
		return SignedIn{}, err
	}
	if err != nil {
		return SignedIn{}, fmt.Errorf("use recovery code: %w", err)
	}

	session, err := service.dependencies.Store.ElevateSession(ctx, caller.SessionID, AuthenticationMethod{Method: MethodRecoveryCode, Timestamp: now})
	if errors.Is(err, ErrSessionNotFound) {
		return SignedIn{}, err
	}
	if err != nil {
		return SignedIn{}, fmt.Errorf("elevate session: %w", err)
	}
	user, err := service.findActiveUser(ctx, caller.UserID)
	if err != nil {
		return SignedIn{}, err
	}
	return service.issueTokens(ctx, user, session, now)
}

// recoveryCodeMessage binds a normalized code to its user, so that a digest copied to another
// user does not match.
func recoveryCodeMessage(userID, normalized string) []byte {
	return []byte(userID + "\x00" + normalized)
}

// drawRecoveryCode draws recoveryCodeLength symbols: 256 is a multiple of 32, so each byte gives
// one symbol without bias.
func drawRecoveryCode(random io.Reader) (string, error) {
	value := make([]byte, recoveryCodeLength)
	if _, err := io.ReadFull(random, value); err != nil {
		return "", err
	}
	for index, octet := range value {
		value[index] = recoveryCodeAlphabet[octet%byte(len(recoveryCodeAlphabet))]
	}
	return string(value), nil
}

// normalizeRecoveryCode accepts a code typed with or without its hyphen, spaces and capitals, and
// the letters Crockford's base32 reads as digits. It reports false for what cannot be a code.
func normalizeRecoveryCode(code string) (string, bool) {
	var normalized strings.Builder
	for _, character := range strings.ToLower(code) {
		switch {
		case character == '-' || character == ' ':
			continue
		case character == 'i' || character == 'l':
			character = '1'
		case character == 'o':
			character = '0'
		case !strings.ContainsRune(recoveryCodeAlphabet, character):
			return "", false
		}
		normalized.WriteRune(character)
	}
	if normalized.Len() != recoveryCodeLength {
		return "", false
	}
	return normalized.String(), true
}
