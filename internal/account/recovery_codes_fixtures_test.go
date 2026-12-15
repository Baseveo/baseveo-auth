package account_test

import (
	"bytes"
	"context"
	"time"

	"github.com/baseveo/baseveo-auth/internal/account"
)

type memoryRecoveryCode struct {
	digest    []byte
	createdAt time.Time
	used      bool
}

// hasVerifiedFactor reports whether the user has a verified factor. The caller holds the mutex.
func (store *memoryStore) hasVerifiedFactor(userID string) bool {
	for _, factor := range store.factors {
		if factor.UserID == userID && factor.Status == account.FactorVerified {
			return true
		}
	}
	return false
}

func (store *memoryStore) ReplaceRecoveryCodes(_ context.Context, userID string, digests [][]byte, createdAt time.Time) error {
	store.mutex.Lock()
	defer store.mutex.Unlock()
	if !store.hasVerifiedFactor(userID) {
		return account.ErrNoVerifiedFactor
	}
	codes := make([]*memoryRecoveryCode, 0, len(digests))
	for _, digest := range digests {
		codes = append(codes, &memoryRecoveryCode{digest: bytes.Clone(digest), createdAt: createdAt})
	}
	store.recoveryCodes[userID] = codes
	return nil
}

func (store *memoryStore) DescribeRecoveryCodes(_ context.Context, userID string) (account.RecoveryCodes, error) {
	store.mutex.Lock()
	defer store.mutex.Unlock()
	var codes account.RecoveryCodes
	for _, code := range store.recoveryCodes[userID] {
		if !code.used {
			codes.Remaining++
		}
		if code.createdAt.After(codes.CreatedAt) {
			codes.CreatedAt = code.createdAt
		}
	}
	return codes, nil
}

func (store *memoryStore) UseRecoveryCode(_ context.Context, userID string, digest []byte, at time.Time, limit account.FactorFailureLimit) error {
	store.mutex.Lock()
	defer store.mutex.Unlock()
	if _, found := store.users[userID]; !found {
		return account.ErrWrongRecoveryCode
	}
	if err := store.checkFactorFailures(userID, at, limit); err != nil {
		return err
	}
	for _, code := range store.recoveryCodes[userID] {
		if !code.used && bytes.Equal(code.digest, digest) {
			code.used = true
			delete(store.factorFailures, userID)
			return nil
		}
	}
	store.factorFailures[userID] = append(store.factorFailures[userID], at)
	return account.ErrWrongRecoveryCode
}
