package account_test

import (
	"bytes"
	"context"
	"time"

	"github.com/baseveo/baseveo-auth/internal/account"
	"github.com/baseveo/baseveo-auth/internal/encryption"
)

// storedKeyIDs are the keys the memory store's factors and recovery codes were written with.
type storedKeyIDs struct {
	factors       map[string]string
	recoveryCodes []string
}

func (store *memoryStore) keyIDs() storedKeyIDs {
	store.mutex.Lock()
	defer store.mutex.Unlock()
	keyIDs := storedKeyIDs{factors: map[string]string{}}
	for id, factor := range store.factors {
		keyIDs.factors[id] = factor.KeyID
	}
	seen := map[string]bool{}
	for _, codes := range store.recoveryCodes {
		for _, code := range codes {
			if !seen[code.keyID] {
				seen[code.keyID] = true
				keyIDs.recoveryCodes = append(keyIDs.recoveryCodes, code.keyID)
			}
		}
	}
	return keyIDs
}

type memoryRecoveryCode struct {
	keyID     string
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

func (store *memoryStore) ReplaceRecoveryCodes(_ context.Context, userID, keyID string, digests [][]byte, createdAt time.Time) error {
	store.mutex.Lock()
	defer store.mutex.Unlock()
	if !store.hasVerifiedFactor(userID) {
		return account.ErrNoVerifiedFactor
	}
	codes := make([]*memoryRecoveryCode, 0, len(digests))
	for _, digest := range digests {
		codes = append(codes, &memoryRecoveryCode{keyID: keyID, digest: bytes.Clone(digest), createdAt: createdAt})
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

func (store *memoryStore) UseRecoveryCode(_ context.Context, userID string, candidates []encryption.KeyedDigest, at time.Time, limit account.FailureLimit) error {
	store.mutex.Lock()
	defer store.mutex.Unlock()
	if _, found := store.users[userID]; !found {
		return account.ErrWrongRecoveryCode
	}
	if err := store.checkFactorFailures(userID, at, limit); err != nil {
		return err
	}
	for _, code := range store.recoveryCodes[userID] {
		for _, candidate := range candidates {
			if !code.used && code.keyID == candidate.KeyID && bytes.Equal(code.digest, candidate.Digest) {
				code.used = true
				delete(store.factorFailures, userID)
				return nil
			}
		}
	}
	store.factorFailures[userID] = append(store.factorFailures[userID], at)
	return account.ErrWrongRecoveryCode
}
