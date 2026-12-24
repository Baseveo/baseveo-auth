// Package cleanup deletes, in the background, the rows the service no longer needs: expired or
// used tokens, ended sessions, and accounts that never confirmed their address.
package cleanup

import (
	"context"
	"log/slog"
	"time"
)

const (
	// Interval separates two runs; the first one starts with the service.
	Interval = time.Hour
	// Grace is how long a token or session stays after it expired, was used or was revoked, so
	// that a late request still gets a precise reason (link_expired, refresh_token_reused,
	// session_revoked) rather than an unknown token.
	Grace = 24 * time.Hour
)

// Policy says which rows a run deletes.
type Policy struct {
	// Now is the time of the run: a user with an email link still valid at this time is kept.
	Now time.Time
	// EndedBefore: tokens, sessions and challenges that expired, were used or were revoked
	// before this time are deleted.
	EndedBefore time.Time
	// UnconfirmedCreatedBefore: users created before this time who never confirmed their
	// address nor signed in are deleted. The zero time keeps them.
	UnconfirmedCreatedBefore time.Time
}

// Result counts the rows a run deleted.
type Result struct {
	RefreshTokens int64
	Sessions      int64
	OneTimeTokens int64
	OAuthFlows    int64
	OAuthCodes    int64
	Challenges    int64
	// PasswordFailures are failed password sign-ins past their window.
	PasswordFailures int64
	EmailDeliveries  int64
	// UnconfirmedUsers were deleted; KeptUnconfirmedUsers could not be, because rows of other
	// tables reference them without ON DELETE CASCADE.
	UnconfirmedUsers     int64
	KeptUnconfirmedUsers int64
}

// Store deletes the rows a policy designates.
type Store interface {
	Clean(ctx context.Context, policy Policy) (Result, error)
}

// Cleaner runs the cleanup.
type Cleaner struct {
	Store Store
	Now   func() time.Time
	// UnconfirmedUserRetention is how long an account that never confirmed its address nor
	// signed in is kept; zero keeps such accounts.
	UnconfirmedUserRetention time.Duration
}

// Policy gives the policy of a run at now.
func (cleaner Cleaner) Policy(now time.Time) Policy {
	policy := Policy{Now: now, EndedBefore: now.Add(-Grace)}
	if cleaner.UnconfirmedUserRetention > 0 {
		policy.UnconfirmedCreatedBefore = now.Add(-cleaner.UnconfirmedUserRetention)
	}
	return policy
}

// RunOnce cleans once and logs what was deleted. A failure is logged too: the next run tries
// again, and the service keeps working with the extra rows.
func (cleaner Cleaner) RunOnce(ctx context.Context) {
	result, err := cleaner.Store.Clean(ctx, cleaner.Policy(cleaner.Now()))
	if err != nil {
		if ctx.Err() == nil {
			slog.ErrorContext(ctx, "cleanup failed", "error", err)
		}
		return
	}
	if result != (Result{}) {
		slog.InfoContext(ctx, "cleanup",
			"refresh_tokens", result.RefreshTokens, "sessions", result.Sessions,
			"one_time_tokens", result.OneTimeTokens, "oauth_flows", result.OAuthFlows,
			"oauth_codes", result.OAuthCodes, "mfa_challenges", result.Challenges,
			"password_failures", result.PasswordFailures, "email_deliveries", result.EmailDeliveries,
			"unconfirmed_users", result.UnconfirmedUsers)
	}
	if result.KeptUnconfirmedUsers > 0 {
		slog.WarnContext(ctx, "cleanup kept unconfirmed users that rows of other tables reference without ON DELETE CASCADE",
			"count", result.KeptUnconfirmedUsers)
	}
}

// Run cleans at once, then every interval, until ctx is done.
func (cleaner Cleaner) Run(ctx context.Context, interval time.Duration) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		cleaner.RunOnce(ctx)
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}
