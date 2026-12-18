package mfakeys_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"log/slog"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/baseveo/baseveo-auth/internal/encryption"
	"github.com/baseveo/baseveo-auth/internal/mfakeys"
)

type storedFactor struct {
	sealed []byte
	keyID  string
}

// memoryStore keeps factors by ID. beforeReseal, when set, runs before each reseal, as another
// request or a stop signal would.
type memoryStore struct {
	factors       map[string]*storedFactor
	recoveryCodes map[string]int
	beforeReseal  func(id string)
}

func (store *memoryStore) KeyUsage(context.Context) ([]mfakeys.Usage, error) {
	usage := map[string]*mfakeys.Usage{}
	entry := func(id string) *mfakeys.Usage {
		if usage[id] == nil {
			usage[id] = &mfakeys.Usage{KeyID: id}
		}
		return usage[id]
	}
	for _, factor := range store.factors {
		entry(factor.keyID).Factors++
	}
	for id, count := range store.recoveryCodes {
		entry(id).RecoveryCodes += count
	}
	result := make([]mfakeys.Usage, 0, len(usage))
	for _, value := range usage {
		result = append(result, *value)
	}
	return result, nil
}

func (store *memoryStore) FactorsToReseal(_ context.Context, keyID, afterID string, limit int) ([]mfakeys.SealedFactor, error) {
	ids := make([]string, 0, len(store.factors))
	for id, factor := range store.factors {
		if factor.keyID != keyID && id > afterID {
			ids = append(ids, id)
		}
	}
	slices.Sort(ids)
	var batch []mfakeys.SealedFactor
	for _, id := range ids[:min(limit, len(ids))] {
		batch = append(batch, mfakeys.SealedFactor{ID: id, SealedSecret: bytes.Clone(store.factors[id].sealed)})
	}
	return batch, nil
}

func (store *memoryStore) ResealFactor(_ context.Context, id string, previous, sealed []byte, keyID string) (bool, error) {
	if store.beforeReseal != nil {
		store.beforeReseal(id)
	}
	factor, found := store.factors[id]
	if !found || !bytes.Equal(factor.sealed, previous) {
		return false, nil
	}
	factor.sealed, factor.keyID = sealed, keyID
	return true, nil
}

func keyring(t *testing.T, writerID string, fills map[string]byte) *encryption.Keyring {
	t.Helper()
	keys := make(map[string]*encryption.Key, len(fills))
	for id, fill := range fills {
		key, err := encryption.ParseKey(base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{fill}, encryption.KeyBytes)))
		require.NoError(t, err)
		keys[id] = key
	}
	result, err := encryption.NewKeyring(keys, writerID)
	require.NoError(t, err)
	return result
}

func fixedRandom() *bytes.Reader {
	return bytes.NewReader(bytes.Repeat([]byte{5}, 4096))
}

// legacyStore holds count factors sealed with the legacy key, each secret being "secret-" + ID.
func legacyStore(t *testing.T, count int) *memoryStore {
	t.Helper()
	legacy := keyring(t, encryption.LegacyKeyID, map[string]byte{encryption.LegacyKeyID: 1})
	store := &memoryStore{factors: map[string]*storedFactor{}, recoveryCodes: map[string]int{}}
	for index := range count {
		id := string(rune('a' + index))
		sealed, keyID, err := legacy.Seal(fixedRandom(), []byte("secret-"+id), []byte(id))
		require.NoError(t, err)
		store.factors[id] = &storedFactor{sealed: sealed, keyID: keyID}
	}
	return store
}

var rotating = map[string]byte{encryption.LegacyKeyID: 1, "2027": 2}

func discardLogs() *slog.Logger {
	return slog.New(slog.DiscardHandler)
}

func TestRotationResealsEveryFactorUnderTheWritingKey(t *testing.T) {
	store := legacyStore(t, 5)
	ring := keyring(t, "2027", rotating)

	report, err := mfakeys.Rotate(t.Context(), store, ring, fixedRandom(), 2, discardLogs())

	require.NoError(t, err)
	assert.Equal(t, mfakeys.Report{Resealed: 5}, report)
	for id, factor := range store.factors {
		assert.Equal(t, "2027", factor.keyID)
		opened, err := keyring(t, "2027", map[string]byte{"2027": 2}).Open(factor.sealed, []byte(id))
		require.NoError(t, err)
		assert.Equal(t, "secret-"+id, string(opened))
	}
}

func TestAnInterruptedRotationResumesWhereItStopped(t *testing.T) {
	store := legacyStore(t, 5)
	ring := keyring(t, "2027", rotating)
	ctx, cancel := context.WithCancel(t.Context())
	store.beforeReseal = func(id string) {
		if id == "b" {
			cancel()
		}
	}

	first, interruption := mfakeys.Rotate(ctx, store, ring, fixedRandom(), 2, discardLogs())
	store.beforeReseal = nil
	second, err := mfakeys.Rotate(t.Context(), store, ring, fixedRandom(), 2, discardLogs())

	require.ErrorIs(t, interruption, context.Canceled)
	require.NoError(t, err)
	assert.Equal(t, mfakeys.Report{Resealed: 2}, first)
	assert.Equal(t, mfakeys.Report{Resealed: 3}, second)
}

func TestRotationLeavesAFactorChangedMeanwhile(t *testing.T) {
	store := legacyStore(t, 2)
	ring := keyring(t, "2027", rotating)
	store.beforeReseal = func(id string) {
		if id == "a" {
			delete(store.factors, "a")
		}
	}

	report, err := mfakeys.Rotate(t.Context(), store, ring, fixedRandom(), 10, discardLogs())

	require.NoError(t, err)
	assert.Equal(t, mfakeys.Report{Resealed: 1, Changed: 1}, report)
}

func TestRotationReportsFactorsItCannotOpenWithoutTheirSecrets(t *testing.T) {
	store := legacyStore(t, 2)
	store.factors["a"].sealed[len(store.factors["a"].sealed)-1] ^= 1
	var logs strings.Builder
	ring := keyring(t, "2027", rotating)

	report, err := mfakeys.Rotate(t.Context(), store, ring, fixedRandom(), 10, slog.New(slog.NewTextHandler(&logs, nil)))

	require.ErrorIs(t, err, mfakeys.ErrRotationIncomplete)
	assert.Equal(t, mfakeys.Report{Resealed: 1, Failed: 1}, report)
	assert.Equal(t, encryption.LegacyKeyID, store.factors["a"].keyID)
	assert.Contains(t, logs.String(), "factor=a")
	assert.NotContains(t, logs.String(), "secret-")
}

func TestRotationWritesNothingWhenEveryFactorUsesTheWritingKey(t *testing.T) {
	store := legacyStore(t, 3)
	ring := keyring(t, encryption.LegacyKeyID, rotating)
	store.beforeReseal = func(string) { t.Fatal("nothing should be resealed") }

	report, err := mfakeys.Rotate(t.Context(), store, ring, fixedRandom(), 10, discardLogs())

	require.NoError(t, err)
	assert.Equal(t, mfakeys.Report{}, report)
}

func TestCheckRefusesToStartWithoutAKeyStillInUse(t *testing.T) {
	store := legacyStore(t, 2)
	store.recoveryCodes[encryption.LegacyKeyID] = 10

	err := mfakeys.Check(t.Context(), store, keyring(t, "2027", map[string]byte{"2027": 2}))

	require.ErrorIs(t, err, mfakeys.ErrMissingKey)
	require.ErrorContains(t, err, "legacy: 2 factors, 10 recovery codes")
}

func TestCheckAcceptsAKeyringThatHoldsEveryKeyInUse(t *testing.T) {
	tests := []struct {
		name  string
		store *memoryStore
		ring  map[string]byte
	}{
		{name: "nothing enrolled yet", store: &memoryStore{}, ring: map[string]byte{"2027": 2}},
		{name: "legacy secrets and both keys", store: legacyStore(t, 2), ring: rotating},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			err := mfakeys.Check(t.Context(), test.store, keyring(t, "2027", test.ring))

			require.NoError(t, err)
		})
	}
}

func TestStatusCountsWhatEachKeyStillProtects(t *testing.T) {
	store := legacyStore(t, 2)
	store.factors["c"] = &storedFactor{sealed: []byte("x"), keyID: "2027"}
	store.recoveryCodes["2027"] = 4

	usage, err := mfakeys.Status(t.Context(), store)

	require.NoError(t, err)
	assert.Equal(t, []mfakeys.Usage{
		{KeyID: "2027", Factors: 1, RecoveryCodes: 4},
		{KeyID: encryption.LegacyKeyID, Factors: 2},
	}, usage)
}

func TestWriteStatusShowsCountsAndWhatCanBeRetired(t *testing.T) {
	usage := []mfakeys.Usage{
		{KeyID: "2027", Factors: 3, RecoveryCodes: 20},
		{KeyID: "2026", Factors: 0, RecoveryCodes: 0},
		{KeyID: encryption.LegacyKeyID, Factors: 0, RecoveryCodes: 4},
		{KeyID: "2020", Factors: 1},
	}
	var output strings.Builder

	err := mfakeys.WriteStatus(&output, usage, keyring(t, "2027", map[string]byte{"2027": 2, "2026": 3, encryption.LegacyKeyID: 1}))

	require.NoError(t, err)
	assert.Equal(t, `Writing key: 2027
2020: 1 factors, 0 recovery codes (not in the keyring: these users cannot use their second factor)
2026: nothing left, can be retired once no backup needs it
2027: 3 factors, 20 recovery codes
legacy: 0 factors, 4 recovery codes (codes stay under this key until used or generated again)
`, output.String())
}
