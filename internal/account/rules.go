package account

import (
	"fmt"
	"net/mail"
	"strings"
	"unicode/utf8"

	"github.com/baseveo/baseveo-auth/internal/password"
)

const (
	// DefaultPasswordMinLength follows NIST SP 800-63B for passwords that are the only factor.
	DefaultPasswordMinLength = 15
	// LowestPasswordMinLength is the floor of PASSWORD_MIN_LENGTH: NIST SP 800-63B's minimum for a
	// password used with a second factor, and the shortest entries of the leaked password list.
	LowestPasswordMinLength = 8
	// HighestPasswordMinLength is the ceiling of PASSWORD_MIN_LENGTH: NIST SP 800-63B asks to
	// accept passwords of at least 64 characters, so no deployment may require more.
	HighestPasswordMinLength = 64
	// minimumMailboxLength keeps a short mailbox name such as "al" from ruling out most passwords.
	minimumMailboxLength = 4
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

// checkPasswordStrength refuses a password shorter than minimumLength characters, too long, on the
// list of common passwords, or containing the normalized email address of its user or the part
// before the @.
func checkPasswordStrength(candidate, normalizedEmail string, minimumLength int) error {
	if utf8.RuneCountInString(candidate) < minimumLength {
		return &ReasonError{
			Kind: ErrWeakPassword, Reason: ReasonPasswordTooShort,
			Message: fmt.Sprintf("%s: use at least %d characters", ErrWeakPassword, minimumLength),
		}
	}
	if len(candidate) > maximumPasswordBytes {
		return &ReasonError{
			Kind: ErrWeakPassword, Reason: ReasonPasswordTooLong,
			Message: fmt.Sprintf("%s: use at most %d bytes", ErrWeakPassword, maximumPasswordBytes),
		}
	}
	if password.IsCommon(candidate) {
		return &ReasonError{
			Kind: ErrWeakPassword, Reason: ReasonPasswordTooCommon,
			Message: fmt.Sprintf("%s: this password is on lists of leaked passwords that attackers try first", ErrWeakPassword),
		}
	}
	if containsEmail(candidate, normalizedEmail) {
		return &ReasonError{
			Kind: ErrWeakPassword, Reason: ReasonPasswordContainsEmail,
			Message: fmt.Sprintf("%s: the password must not contain the email address", ErrWeakPassword),
		}
	}
	return nil
}

// containsEmail reports whether candidate, case ignored, contains normalizedEmail or its mailbox
// name: the first guesses of anyone who knows the address.
func containsEmail(candidate, normalizedEmail string) bool {
	lowered := strings.ToLower(candidate)
	if strings.Contains(lowered, normalizedEmail) {
		return true
	}
	mailbox, _, _ := strings.Cut(normalizedEmail, "@")
	return utf8.RuneCountInString(mailbox) >= minimumMailboxLength && strings.Contains(lowered, mailbox)
}
