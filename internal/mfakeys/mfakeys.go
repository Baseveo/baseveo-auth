// Package mfakeys rotates MFA_ENCRYPTION_KEY: it tells which keys the stored second factors still
// need, refuses to start without one of them, and reseals TOTP secrets under the writing key.
// Recovery codes cannot be resealed, since only their digests are stored: a key stays needed
// until its codes are used or generated again.
package mfakeys

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"slices"
	"strings"
)

// Errors of Check and Rotate.
var (
	ErrMissingKey = errors.New("MFA keys still in use are missing from the keyring")
	// ErrRotationIncomplete means some secrets could not be opened: the log names their factors.
	ErrRotationIncomplete = errors.New("some TOTP secrets were not resealed")
)

// Usage counts what a key still protects: TOTP secrets it sealed and unused recovery codes it
// digested.
type Usage struct {
	KeyID         string
	Factors       int
	RecoveryCodes int
}

// SealedFactor is the sealed TOTP secret of a factor, bound to its ID.
type SealedFactor struct {
	ID           string
	SealedSecret []byte
}

// Store reads and reseals the stored secrets.
type Store interface {
	// KeyUsage counts, per key, the factors and unused recovery codes that need it.
	KeyUsage(ctx context.Context) ([]Usage, error)
	// FactorsToReseal returns at most limit factors sealed under another key than keyID, with
	// an ID above afterID, in ID order.
	FactorsToReseal(ctx context.Context, keyID, afterID string, limit int) ([]SealedFactor, error)
	// ResealFactor stores sealed in place of previous and returns false, writing nothing, when
	// the factor is gone or its secret is no longer previous.
	ResealFactor(ctx context.Context, id string, previous, sealed []byte, keyID string) (bool, error)
}

// Keyring opens secrets under any of its keys and seals under one; encryption.Keyring is one.
type Keyring interface {
	Seal(random io.Reader, plaintext, associatedData []byte) ([]byte, string, error)
	Open(sealed, associatedData []byte) ([]byte, error)
	WriterID() string
	Has(id string) bool
	// IDs lists the keys, in ID order.
	IDs() []string
}

// Report counts what a rotation did.
type Report struct {
	// Resealed factors now use the writing key.
	Resealed int
	// Changed factors were deleted or resealed by someone else meanwhile, and left as they are.
	Changed int
	// Failed factors could not be opened and still need their key.
	Failed int
}

// Status counts what each key protects, ordered by key ID. It writes nothing.
func Status(ctx context.Context, store Store) ([]Usage, error) {
	usage, err := store.KeyUsage(ctx)
	if err != nil {
		return nil, fmt.Errorf("count MFA key usage: %w", err)
	}
	slices.SortFunc(usage, func(first, second Usage) int { return cmp.Compare(first.KeyID, second.KeyID) })
	return usage, nil
}

// Check refuses a keyring that lacks a key some factor or unused recovery code still needs:
// starting without it would lock those users out of their second factor.
func Check(ctx context.Context, store Store, keyring Keyring) error {
	usage, err := Status(ctx, store)
	if err != nil {
		return err
	}
	var missing []string
	for _, key := range usage {
		if !keyring.Has(key.KeyID) && key.Factors+key.RecoveryCodes > 0 {
			missing = append(missing, fmt.Sprintf("%s: %d factors, %d recovery codes", key.KeyID, key.Factors, key.RecoveryCodes))
		}
	}
	if len(missing) > 0 {
		return fmt.Errorf("%w (%s): add them back to MFA_ENCRYPTION_KEYS", ErrMissingKey, strings.Join(missing, "; "))
	}
	return nil
}

// Rotate reseals, batch by batch, every TOTP secret that another key sealed under the writing key
// of keyring. A stopped rotation resumes from what is left. Each reseal only applies to the
// secret it read, so a concurrent verification or deletion is never undone. The log carries
// counts and factor IDs, never secrets.
func Rotate(ctx context.Context, store Store, keyring Keyring, random io.Reader, batchSize int, logger *slog.Logger) (Report, error) {
	writerID := keyring.WriterID()
	var report Report
	afterID := ""
	for {
		if err := ctx.Err(); err != nil {
			logger.Warn("MFA key rotation stopped: run it again to resume", "resealed", report.Resealed, "changed", report.Changed, "failed", report.Failed)
			return report, err
		}
		batch, err := store.FactorsToReseal(ctx, writerID, afterID, batchSize)
		if err != nil {
			return report, fmt.Errorf("list factors to reseal: %w", err)
		}
		if len(batch) == 0 {
			break
		}
		for _, factor := range batch {
			afterID = factor.ID
			if err := resealFactor(ctx, store, keyring, random, factor, &report, logger); err != nil {
				return report, err
			}
		}
		logger.Info("MFA key rotation batch done", "key", writerID, "resealed", report.Resealed, "changed", report.Changed, "failed", report.Failed, "last_factor", afterID)
	}
	logger.Info("MFA key rotation finished", "key", writerID, "resealed", report.Resealed, "changed", report.Changed, "failed", report.Failed)
	if report.Failed > 0 {
		return report, fmt.Errorf("%w: %d factors", ErrRotationIncomplete, report.Failed)
	}
	return report, nil
}

func resealFactor(ctx context.Context, store Store, keyring Keyring, random io.Reader, factor SealedFactor, report *Report, logger *slog.Logger) error {
	secret, err := keyring.Open(factor.SealedSecret, []byte(factor.ID))
	if err != nil {
		report.Failed++
		logger.Error("cannot open the TOTP secret of a factor", "factor", factor.ID, "error", err)
		return nil
	}
	sealed, keyID, err := keyring.Seal(random, secret, []byte(factor.ID))
	clear(secret)
	if err != nil {
		return fmt.Errorf("seal TOTP secret of factor %s: %w", factor.ID, err)
	}
	resealed, err := store.ResealFactor(ctx, factor.ID, factor.SealedSecret, sealed, keyID)
	if err != nil {
		return fmt.Errorf("reseal factor %s: %w", factor.ID, err)
	}
	if resealed {
		report.Resealed++
	} else {
		report.Changed++
	}
	return nil
}

// WriteStatus writes what each key protects, for an operator deciding whether a key can be
// retired. Keys of the keyring that protect nothing are listed too.
func WriteStatus(writer io.Writer, usage []Usage, keyring Keyring) error {
	byKey := make(map[string]Usage, len(usage))
	for _, key := range usage {
		byKey[key.KeyID] = key
	}
	for _, id := range keyring.IDs() {
		if _, found := byKey[id]; !found {
			byKey[id] = Usage{KeyID: id}
		}
	}
	lines := []string{"Writing key: " + keyring.WriterID()}
	for _, id := range slices.Sorted(maps.Keys(byKey)) {
		key := byKey[id]
		counts := fmt.Sprintf("%s: %d factors, %d recovery codes", id, key.Factors, key.RecoveryCodes)
		switch {
		case !keyring.Has(id):
			lines = append(lines, counts+" (not in the keyring: these users cannot use their second factor)")
		case key.Factors+key.RecoveryCodes == 0 && id != keyring.WriterID():
			lines = append(lines, id+": nothing left, can be retired once no backup needs it")
		case key.Factors == 0 && id != keyring.WriterID():
			lines = append(lines, counts+" (codes stay under this key until used or generated again)")
		default:
			lines = append(lines, counts)
		}
	}
	if _, err := io.WriteString(writer, strings.Join(lines, "\n")+"\n"); err != nil {
		return fmt.Errorf("write MFA key status: %w", err)
	}
	return nil
}
