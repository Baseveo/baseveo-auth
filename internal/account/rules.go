package account

import (
	"fmt"
	"net/mail"
	"strings"
	"unicode/utf8"
)

const (
	minimumPasswordLength = 8
	// maximumPasswordBytes caps the work an attacker can force on the hasher with huge inputs.
	maximumPasswordBytes = 256
	maximumEmailLength   = 254
)

// normalizeEmail accepts a bare address and lowercases it, so that one mailbox maps to one account.
func normalizeEmail(email string) (string, error) {
	trimmed := strings.TrimSpace(email)
	if trimmed == "" || len(trimmed) > maximumEmailLength {
		return "", ErrInvalidEmail
	}

	address, err := mail.ParseAddress(trimmed)
	if err != nil {
		return "", fmt.Errorf("%w: %w", ErrInvalidEmail, err)
	}
	// Reject display-name forms such as "Alice <alice@example.com>".
	if address.Name != "" || address.Address != trimmed {
		return "", ErrInvalidEmail
	}
	return strings.ToLower(trimmed), nil
}

func checkPasswordStrength(password string) error {
	if utf8.RuneCountInString(password) < minimumPasswordLength {
		return &ReasonError{
			Kind: ErrWeakPassword, Reason: ReasonPasswordTooShort,
			Message: fmt.Sprintf("%s: use at least %d characters", ErrWeakPassword, minimumPasswordLength),
		}
	}
	if len(password) > maximumPasswordBytes {
		return &ReasonError{
			Kind: ErrWeakPassword, Reason: ReasonPasswordTooLong,
			Message: fmt.Sprintf("%s: use at most %d bytes", ErrWeakPassword, maximumPasswordBytes),
		}
	}
	return nil
}
