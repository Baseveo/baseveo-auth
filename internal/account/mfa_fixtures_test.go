package account_test

import (
	"context"
	"slices"
	"time"

	"github.com/baseveo/baseveo-auth/internal/account"
)

type memoryChallenge struct {
	userID         string
	factorID       string
	sessionID      string
	expiresAt      time.Time
	used           bool
	failedAttempts int
}

// syncFactors copies the user's factors into their user, as the Postgres store reads them.
// The caller holds the mutex.
func (store *memoryStore) syncFactors(userID string) {
	user, found := store.users[userID]
	if !found {
		return
	}
	user.Factors = nil
	for _, factor := range store.factors {
		if factor.UserID == userID {
			user.Factors = append(user.Factors, factor.Factor)
		}
	}
	slices.SortFunc(user.Factors, func(first, second account.Factor) int {
		return first.CreatedAt.Compare(second.CreatedAt)
	})
	store.users[userID] = user
}

func (store *memoryStore) CreateFactor(_ context.Context, newFactor account.NewFactor, maximum int) (account.Factor, error) {
	store.mutex.Lock()
	defer store.mutex.Unlock()
	count := 0
	for id, factor := range store.factors {
		if factor.UserID != newFactor.UserID {
			continue
		}
		if factor.Status == account.FactorUnverified {
			delete(store.factors, id)
			continue
		}
		if newFactor.FriendlyName != "" && factor.FriendlyName == newFactor.FriendlyName {
			return account.Factor{}, account.ErrFactorNameTaken
		}
		count++
	}
	if count >= maximum {
		return account.Factor{}, account.ErrTooManyFactors
	}
	stored := &account.StoredFactor{
		Factor: account.Factor{
			ID: newFactor.ID, FriendlyName: newFactor.FriendlyName, Type: account.FactorTypeTOTP,
			Status: account.FactorUnverified, CreatedAt: newFactor.CreatedAt, UpdatedAt: newFactor.CreatedAt,
		},
		UserID: newFactor.UserID, SealedSecret: newFactor.SealedSecret, KeyID: newFactor.KeyID,
	}
	store.factors[newFactor.ID] = stored
	store.syncFactors(newFactor.UserID)
	return stored.Factor, nil
}

func (store *memoryStore) FindFactor(_ context.Context, userID, factorID string) (account.StoredFactor, error) {
	store.mutex.Lock()
	defer store.mutex.Unlock()
	factor, found := store.factors[factorID]
	if !found || factor.UserID != userID {
		return account.StoredFactor{}, account.ErrFactorNotFound
	}
	return *factor, nil
}

func (store *memoryStore) DeleteFactor(_ context.Context, userID, factorID string) error {
	store.mutex.Lock()
	defer store.mutex.Unlock()
	factor, found := store.factors[factorID]
	if !found || factor.UserID != userID {
		return account.ErrFactorNotFound
	}
	delete(store.factors, factorID)
	store.syncFactors(userID)
	if !store.hasVerifiedFactor(userID) {
		delete(store.recoveryCodes, userID)
	}
	return nil
}

func (store *memoryStore) DeleteFactors(_ context.Context, userID string) error {
	store.mutex.Lock()
	defer store.mutex.Unlock()
	for id, factor := range store.factors {
		if factor.UserID == userID {
			delete(store.factors, id)
		}
	}
	store.syncFactors(userID)
	delete(store.recoveryCodes, userID)
	return nil
}

func (store *memoryStore) CreateChallenge(_ context.Context, challenge account.NewChallenge) (account.Challenge, error) {
	store.mutex.Lock()
	defer store.mutex.Unlock()
	id := store.newID()
	store.challenges[id] = &memoryChallenge{
		userID: store.factors[challenge.FactorID].UserID, factorID: challenge.FactorID,
		sessionID: challenge.SessionID, expiresAt: challenge.ExpiresAt,
	}
	return account.Challenge{ID: id, ExpiresAt: challenge.ExpiresAt}, nil
}

func (store *memoryStore) VerifyChallenge(_ context.Context, attempt account.ChallengeAttempt, maximumAttempts int, limit account.FailureLimit, check account.CodeCheck) (account.Factor, error) {
	store.mutex.Lock()
	defer store.mutex.Unlock()
	if _, found := store.users[attempt.UserID]; !found {
		return account.Factor{}, account.ErrUnknownChallenge
	}
	if err := store.checkFactorFailures(attempt.UserID, attempt.At, limit); err != nil {
		return account.Factor{}, err
	}
	challenge, found := store.challenges[attempt.ChallengeID]
	factor, factorFound := store.factors[attempt.FactorID]
	switch {
	case !found || !factorFound || challenge.factorID != attempt.FactorID || challenge.userID != attempt.UserID ||
		challenge.sessionID != attempt.SessionID:
		return account.Factor{}, account.ErrUnknownChallenge
	case challenge.used:
		return account.Factor{}, account.ErrChallengeUsed
	case !attempt.At.Before(challenge.expiresAt):
		return account.Factor{}, account.ErrChallengeExpired
	case challenge.failedAttempts >= maximumAttempts:
		return account.Factor{}, account.ErrChallengeExhausted
	}
	step, matched, err := check(*factor)
	if err != nil {
		return account.Factor{}, err
	}
	if !matched {
		challenge.failedAttempts++
		store.factorFailures[attempt.UserID] = append(store.factorFailures[attempt.UserID], attempt.At)
		return account.Factor{}, account.ErrWrongTOTPCode
	}
	delete(store.factorFailures, attempt.UserID)
	challenge.used = true
	factor.LastUsedStep = step
	if factor.Status != account.FactorVerified {
		factor.Status, factor.UpdatedAt = account.FactorVerified, attempt.At
	}
	store.syncFactors(factor.UserID)
	return factor.Factor, nil
}

// checkFactorFailures drops the user's wrong codes older than the window, then refuses when the
// remaining ones reach the limit, as the Postgres store does. The caller holds the mutex.
func (store *memoryStore) checkFactorFailures(userID string, at time.Time, limit account.FailureLimit) error {
	windowStart := at.Add(-limit.Window)
	failures := slices.DeleteFunc(store.factorFailures[userID], func(failedAt time.Time) bool { return !failedAt.After(windowStart) })
	store.factorFailures[userID] = failures
	if len(failures) >= limit.Maximum {
		return &account.AttemptLimitError{Kind: account.ErrTooManyFactorAttempts, RetryAfter: slices.MinFunc(failures, time.Time.Compare).Sub(windowStart)}
	}
	return nil
}
