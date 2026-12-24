// Package encryption seals small secrets, such as TOTP secrets, with AES-256-GCM under a key
// kept outside the database, so that a leaked database alone does not reveal them.
package encryption

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
)

// KeyBytes is the size of a key: AES-256.
const KeyBytes = 32

// version prefixes every sealed secret, so that a later key or algorithm can be told apart.
const version byte = 1

// Errors of Open and ParseKey.
var (
	ErrInvalidKey = errors.New("encryption key must be 32 bytes encoded in base64")
	// ErrCannotOpen covers a secret sealed with another key, for other associated data, or
	// altered since.
	ErrCannotOpen = errors.New("cannot open the sealed secret")
)

// digestKeyInfo derives the HMAC key of Digest from the key, so that the same bytes never serve
// two algorithms.
const digestKeyInfo = "baseveo-auth digest"

// Key seals and opens secrets, and digests those that only need to be recognized.
type Key struct {
	aead      cipher.AEAD
	digestKey []byte
}

// GenerateKey draws a new key from random and encodes it for configuration.
func GenerateKey(random io.Reader) (string, error) {
	key := make([]byte, KeyBytes)
	if _, err := io.ReadFull(random, key); err != nil {
		return "", fmt.Errorf("draw encryption key: %w", err)
	}
	return base64.StdEncoding.EncodeToString(key), nil
}

// ParseKey reads a key encoded by GenerateKey.
func ParseKey(encoded string) (*Key, error) {
	raw, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil || len(raw) != KeyBytes {
		return nil, ErrInvalidKey
	}
	return newKey(raw)
}

func newKey(raw []byte) (*Key, error) {
	block, err := aes.NewCipher(raw)
	if err != nil {
		return nil, fmt.Errorf("create AES cipher: %w", err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("create GCM: %w", err)
	}
	digestKey, err := hkdf.Key(sha256.New, raw, nil, digestKeyInfo, sha256.Size)
	if err != nil {
		return nil, fmt.Errorf("derive digest key: %w", err)
	}
	return &Key{aead: aead, digestKey: digestKey}, nil
}

// DeriveKey returns the key that secret gives for one use, which info names: keys derived for
// different uses are unrelated, and none reveals the secret.
func DeriveKey(secret, info string) (*Key, error) {
	raw, err := hkdf.Key(sha256.New, []byte(secret), nil, info, KeyBytes)
	if err != nil {
		return nil, fmt.Errorf("derive key: %w", err)
	}
	return newKey(raw)
}

// ID tells keys apart without revealing them.
func (key *Key) ID() string {
	return hex.EncodeToString(key.Digest([]byte("key ID"))[:8])
}

// Seal encrypts plaintext with a random nonce drawn from random. associatedData is not stored
// but must be given again to Open: binding a secret to its row keeps it from being copied to
// another one.
func (key *Key) Seal(random io.Reader, plaintext, associatedData []byte) ([]byte, error) {
	nonce := make([]byte, key.aead.NonceSize())
	if _, err := io.ReadFull(random, nonce); err != nil {
		return nil, fmt.Errorf("draw nonce: %w", err)
	}
	sealed := append([]byte{version}, nonce...)
	return key.aead.Seal(sealed, nonce, plaintext, associatedData), nil
}

// Open decrypts what Seal returned for the same associatedData.
func (key *Key) Open(sealed, associatedData []byte) ([]byte, error) {
	nonceSize := key.aead.NonceSize()
	if len(sealed) < 1+nonceSize || sealed[0] != version {
		return nil, ErrCannotOpen
	}
	plaintext, err := key.aead.Open(nil, sealed[1:1+nonceSize], sealed[1+nonceSize:], associatedData)
	if err != nil {
		return nil, ErrCannotOpen
	}
	return plaintext, nil
}

// sealWithHeader seals like Seal after header, which is authenticated with associatedData: a
// header changed afterwards, such as the ID of another key, makes Open fail.
func (key *Key) sealWithHeader(random io.Reader, header, plaintext, associatedData []byte) ([]byte, error) {
	nonce := make([]byte, key.aead.NonceSize())
	if _, err := io.ReadFull(random, nonce); err != nil {
		return nil, fmt.Errorf("draw nonce: %w", err)
	}
	sealed := append(bytes.Clone(header), nonce...)
	return key.aead.Seal(sealed, nonce, plaintext, append(bytes.Clone(header), associatedData...)), nil
}

// openWithHeader opens what sealWithHeader returned, whose header is the first headerSize bytes.
func (key *Key) openWithHeader(sealed []byte, headerSize int, associatedData []byte) ([]byte, error) {
	nonceSize := key.aead.NonceSize()
	if len(sealed) < headerSize+nonceSize {
		return nil, ErrCannotOpen
	}
	header := sealed[:headerSize]
	nonce := sealed[headerSize : headerSize+nonceSize]
	plaintext, err := key.aead.Open(nil, nonce, sealed[headerSize+nonceSize:], append(bytes.Clone(header), associatedData...))
	if err != nil {
		return nil, ErrCannotOpen
	}
	return plaintext, nil
}

// Digest returns the HMAC-SHA256 of message under a key derived from the key. A secret that is
// only compared, such as a recovery code, is stored as its digest: without the key, a leaked
// database does not allow trying candidates offline.
func (key *Key) Digest(message []byte) []byte {
	mac := hmac.New(sha256.New, key.digestKey)
	mac.Write(message)
	return mac.Sum(nil)
}
