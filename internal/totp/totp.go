// Package totp computes the time-based one-time passwords of RFC 6238 that authenticator apps
// show: HMAC-SHA-1, six digits, a new code every 30 seconds (decision 0023).
package totp

import (
	"crypto/hmac"
	"crypto/sha1" //nolint:gosec // G505: RFC 6238 and every authenticator app use HMAC-SHA-1, which HOTP needs only as a PRF.
	"crypto/subtle"
	"encoding/base32"
	"encoding/binary"
	"fmt"
	"io"
	"net/url"
	"strings"
	"time"
)

const (
	// Digits is the length of a code.
	Digits = 6
	// Period is how long a code lasts.
	Period = 30 * time.Second
	// SecretBytes is the size of a secret: 160 bits, as RFC 4226 recommends.
	SecretBytes = 20
	// skew is how many steps before and after the current one are still accepted, for a phone
	// whose clock drifts a little or a user who types slowly.
	skew = 1
)

// secretEncoding is how authenticator apps expect secrets: base32 without padding.
var secretEncoding = base32.StdEncoding.WithPadding(base32.NoPadding)

// NewSecret draws a random secret from random.
func NewSecret(random io.Reader) ([]byte, error) {
	secret := make([]byte, SecretBytes)
	if _, err := io.ReadFull(random, secret); err != nil {
		return nil, fmt.Errorf("draw TOTP secret: %w", err)
	}
	return secret, nil
}

// EncodeSecret writes a secret the way a user types it into an authenticator app.
func EncodeSecret(secret []byte) string {
	return secretEncoding.EncodeToString(secret)
}

// Step is the number of the 30-second period that holds at.
func Step(at time.Time) int64 {
	return at.Unix() / int64(Period/time.Second)
}

// Code is the code of secret for step, as RFC 4226 computes it.
func Code(secret []byte, step int64) string {
	var counter [8]byte
	binary.BigEndian.PutUint64(counter[:], uint64(step)) //nolint:gosec // G115: steps after 1970 are positive.
	mac := hmac.New(sha1.New, secret)
	mac.Write(counter[:])
	sum := mac.Sum(nil)
	offset := sum[len(sum)-1] & 0x0f
	value := binary.BigEndian.Uint32(sum[offset:offset+4]) & 0x7fffffff
	return fmt.Sprintf("%0*d", Digits, value%1_000_000)
}

// Match looks for the step whose code is code, among the current step at and its neighbours,
// keeping only steps after lastUsedStep: a code already accepted cannot be replayed, even while
// it is still shown. It returns the matching step, or false.
func Match(secret []byte, code string, at time.Time, lastUsedStep int64) (int64, bool) {
	if len(code) != Digits {
		return 0, false
	}
	current := Step(at)
	matched, found := int64(0), false
	// Every candidate is computed and compared, so the time taken does not tell which matched.
	for step := current - skew; step <= current+skew; step++ {
		equal := subtle.ConstantTimeCompare([]byte(Code(secret, step)), []byte(code)) == 1
		if equal && step > lastUsedStep && !found {
			matched, found = step, true
		}
	}
	return matched, found
}

// URI is the otpauth:// address an authenticator app reads from a QR code. issuer names the
// application and account the user, both shown in the app's list.
func URI(issuer, account string, secret []byte) string {
	label := url.PathEscape(account)
	if issuer != "" {
		label = url.PathEscape(issuer) + ":" + label
	}
	parameters := url.Values{}
	parameters.Set("secret", EncodeSecret(secret))
	if issuer != "" {
		parameters.Set("issuer", issuer)
	}
	parameters.Set("algorithm", "SHA1")
	parameters.Set("digits", fmt.Sprint(Digits))
	parameters.Set("period", fmt.Sprint(int(Period/time.Second)))
	// Apps read the query by hand; %20 is understood everywhere, + is not.
	return "otpauth://totp/" + label + "?" + strings.ReplaceAll(parameters.Encode(), "+", "%20")
}
