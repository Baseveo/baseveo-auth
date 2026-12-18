package encryption

import (
	"crypto/hmac"
	"errors"
	"fmt"
	"io"
	"regexp"
	"sort"
)

// LegacyKeyID names the key of MFA_ENCRYPTION_KEY, which sealed every secret written before key
// IDs existed: those secrets carry version 1 and no ID.
const LegacyKeyID = "legacy"

// keyringVersion prefixes a secret sealed under a named key: [2][length of ID][ID][nonce][...].
const keyringVersion byte = 2

// keyIDPattern keeps IDs short and free of the separators of MFA_ENCRYPTION_KEYS.
var keyIDPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,31}$`)

// Errors of NewKeyring and Keyring.
var (
	// ErrUnknownKey means a secret, or the writing key, names a key the keyring does not hold.
	ErrUnknownKey   = errors.New("unknown encryption key")
	ErrInvalidKeyID = errors.New("key ID must be 1 to 32 lowercase letters, digits, - or _, starting with a letter or digit")
	// ErrReusedKey refuses the same key under two IDs: removing one ID would not retire the key.
	ErrReusedKey = errors.New("the same key is configured under two IDs")
)

// KeyedDigest is a digest and the ID of the key that made it.
type KeyedDigest struct {
	KeyID  string
	Digest []byte
}

// Keyring holds every key that may open a secret, and the one key that seals new ones. Several
// keys let a rotation run while secrets sealed under the previous key are still in use.
type Keyring struct {
	keys     map[string]*Key
	writerID string
}

// NewKeyring checks the keys and the ID of the writing key.
func NewKeyring(keys map[string]*Key, writerID string) (*Keyring, error) {
	if _, found := keys[writerID]; !found {
		return nil, fmt.Errorf("%w: the writing key %q is not in the keyring", ErrUnknownKey, writerID)
	}
	ids := sortedIDs(keys)
	for index, id := range ids {
		if !keyIDPattern.MatchString(id) {
			return nil, fmt.Errorf("%w: %q", ErrInvalidKeyID, id)
		}
		for _, other := range ids[index+1:] {
			if hmac.Equal(keys[id].digestKey, keys[other].digestKey) {
				return nil, fmt.Errorf("%w: %s and %s", ErrReusedKey, id, other)
			}
		}
	}
	return &Keyring{keys: keys, writerID: writerID}, nil
}

// WriterID is the ID of the key that seals new secrets and digests new codes.
func (keyring *Keyring) WriterID() string {
	return keyring.writerID
}

// IDs lists the keys of the keyring, in ID order.
func (keyring *Keyring) IDs() []string {
	return sortedIDs(keyring.keys)
}

// Has tells whether the keyring holds the key with this ID.
func (keyring *Keyring) Has(id string) bool {
	_, found := keyring.keys[id]
	return found
}

// Seal encrypts plaintext under the writing key and returns that key's ID. The legacy key writes
// version 1, which an instance older than key IDs can still open during a rolling upgrade.
func (keyring *Keyring) Seal(random io.Reader, plaintext, associatedData []byte) ([]byte, string, error) {
	key := keyring.keys[keyring.writerID]
	if keyring.writerID == LegacyKeyID {
		sealed, err := key.Seal(random, plaintext, associatedData)
		return sealed, LegacyKeyID, err
	}
	header := append([]byte{keyringVersion, byte(len(keyring.writerID))}, keyring.writerID...) //nolint:gosec // G115: NewKeyring keeps IDs to 32 bytes
	sealed, err := key.sealWithHeader(random, header, plaintext, associatedData)
	return sealed, keyring.writerID, err
}

// Open decrypts a secret sealed under any key of the keyring.
func (keyring *Keyring) Open(sealed, associatedData []byte) ([]byte, error) {
	id, err := KeyIDOf(sealed)
	if err != nil {
		return nil, err
	}
	key, found := keyring.keys[id]
	if !found {
		return nil, fmt.Errorf("%w: %s", ErrUnknownKey, id)
	}
	if id == LegacyKeyID && sealed[0] == version {
		return key.Open(sealed, associatedData)
	}
	return key.openWithHeader(sealed, 2+len(id), associatedData)
}

// KeyIDOf reads the ID of the key a secret needs, without opening it: version 1 needs the legacy
// key. The ID is authenticated by Open, not here.
func KeyIDOf(sealed []byte) (string, error) {
	if len(sealed) > 0 && sealed[0] == version {
		return LegacyKeyID, nil
	}
	if len(sealed) < 2 || sealed[0] != keyringVersion || len(sealed) < 2+int(sealed[1]) {
		return "", ErrCannotOpen
	}
	id := string(sealed[2 : 2+int(sealed[1])])
	if !keyIDPattern.MatchString(id) {
		return "", ErrCannotOpen
	}
	return id, nil
}

// Digest digests message under the writing key, for a code being stored.
func (keyring *Keyring) Digest(message []byte) KeyedDigest {
	return KeyedDigest{KeyID: keyring.writerID, Digest: keyring.keys[keyring.writerID].Digest(message)}
}

// Digests digests message under every key, the writing key first, so that a code stored under
// any of them is recognized.
func (keyring *Keyring) Digests(message []byte) []KeyedDigest {
	digests := []KeyedDigest{keyring.Digest(message)}
	for _, id := range sortedIDs(keyring.keys) {
		if id != keyring.writerID {
			digests = append(digests, KeyedDigest{KeyID: id, Digest: keyring.keys[id].Digest(message)})
		}
	}
	return digests
}

func sortedIDs(keys map[string]*Key) []string {
	ids := make([]string, 0, len(keys))
	for id := range keys {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	return ids
}
