package account

import (
	"errors"
	"time"
)

// passwordFailureLimit slows down password guessing for one address spread over many client
// addresses, which the gateway's per-address limit cannot see. Other ways to sign in, such as a
// link by email, keep working meanwhile.
var passwordFailureLimit = FailureLimit{Maximum: 10, Window: 15 * time.Minute}

// ErrTooManySignInAttempts is the kind of the AttemptLimitError of password sign-ins. It says
// the same whether or not the address has an account.
var ErrTooManySignInAttempts = errors.New("too many failed sign-ins for this address: try again later, or sign in another way")

// FailureLimit bounds the failed attempts of one kind, such as wrong second factor codes or
// passwords, counted over a sliding window.
type FailureLimit struct {
	// Maximum failures within Window make every attempt refused, a right one included, until the
	// oldest of them leaves the window.
	Maximum int
	Window  time.Duration
}

// AttemptLimitError refuses an attempt once its FailureLimit is reached, a right one included,
// so that the answer never tells which guess was right.
type AttemptLimitError struct {
	// Kind is the error the refusal wraps, such as ErrTooManyFactorAttempts.
	Kind error
	// RetryAfter is how long until the oldest failure in the window leaves it.
	RetryAfter time.Duration
}

func (limitError *AttemptLimitError) Error() string { return limitError.Kind.Error() }

func (limitError *AttemptLimitError) Unwrap() error { return limitError.Kind }
