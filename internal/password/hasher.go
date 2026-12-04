// Package password hashes passwords with Argon2id and checks them against stored hashes.
package password

import (
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"strings"

	"golang.org/x/crypto/argon2"
)

// Parameters tunes the cost of Argon2id. Memory is in KiB.
type Parameters struct {
	Memory      uint32
	Iterations  uint32
	Parallelism uint8
	SaltLength  uint32
	KeyLength   uint32
}

// RecommendedParameters follow the OWASP Password Storage Cheat Sheet minimum for Argon2id.
var RecommendedParameters = Parameters{
	Memory:      19 * 1024,
	Iterations:  2,
	Parallelism: 1,
	SaltLength:  16,
	KeyLength:   32,
}

// maximumKeyLength rejects stored hashes that would make verification allocate absurd amounts.
const maximumKeyLength = 1024

// ErrMalformedHash is returned when a stored hash is not a PHC-formatted Argon2id hash.
var ErrMalformedHash = errors.New("malformed password hash")

// Hasher produces and checks PHC-formatted Argon2id hashes.
type Hasher struct {
	parameters Parameters
	random     io.Reader
}

// NewHasher returns a hasher drawing salts from random, which must be crypto/rand.Reader in production.
func NewHasher(parameters Parameters, random io.Reader) *Hasher {
	return &Hasher{parameters: parameters, random: random}
}

// Hash returns the password's hash in PHC format, with its own random salt.
func (hasher *Hasher) Hash(password string) (string, error) {
	salt := make([]byte, hasher.parameters.SaltLength)
	if _, err := io.ReadFull(hasher.random, salt); err != nil {
		return "", fmt.Errorf("generate salt: %w", err)
	}

	key := argon2.IDKey([]byte(password), salt,
		hasher.parameters.Iterations, hasher.parameters.Memory, hasher.parameters.Parallelism, hasher.parameters.KeyLength)

	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s",
		argon2.Version,
		hasher.parameters.Memory, hasher.parameters.Iterations, hasher.parameters.Parallelism,
		base64.RawStdEncoding.EncodeToString(salt),
		base64.RawStdEncoding.EncodeToString(key),
	), nil
}

// Verify reports whether password matches encodedHash. The parameters stored in the hash are
// used, so hashes made with older, cheaper parameters keep working after a cost increase.
func (hasher *Hasher) Verify(password, encodedHash string) (bool, error) {
	parameters, salt, key, err := decode(encodedHash)
	if err != nil {
		return false, err
	}

	candidate := argon2.IDKey([]byte(password), salt,
		parameters.Iterations, parameters.Memory, parameters.Parallelism, parameters.KeyLength)

	return subtle.ConstantTimeCompare(candidate, key) == 1, nil
}

func decode(encodedHash string) (Parameters, []byte, []byte, error) {
	// Expected: "", "argon2id", "v=19", "m=...,t=...,p=...", salt, key.
	parts := strings.Split(encodedHash, "$")
	if len(parts) != 6 || parts[0] != "" || parts[1] != "argon2id" {
		return Parameters{}, nil, nil, ErrMalformedHash
	}

	var version int
	if _, err := fmt.Sscanf(parts[2], "v=%d", &version); err != nil {
		return Parameters{}, nil, nil, fmt.Errorf("%w: version: %w", ErrMalformedHash, err)
	}
	if version != argon2.Version {
		return Parameters{}, nil, nil, fmt.Errorf("%w: unsupported version %d", ErrMalformedHash, version)
	}

	var parameters Parameters
	if _, err := fmt.Sscanf(parts[3], "m=%d,t=%d,p=%d",
		&parameters.Memory, &parameters.Iterations, &parameters.Parallelism); err != nil {
		return Parameters{}, nil, nil, fmt.Errorf("%w: parameters: %w", ErrMalformedHash, err)
	}

	salt, err := base64.RawStdEncoding.DecodeString(parts[4])
	if err != nil {
		return Parameters{}, nil, nil, fmt.Errorf("%w: salt: %w", ErrMalformedHash, err)
	}
	key, err := base64.RawStdEncoding.DecodeString(parts[5])
	if err != nil {
		return Parameters{}, nil, nil, fmt.Errorf("%w: key: %w", ErrMalformedHash, err)
	}
	if len(key) == 0 || len(key) > maximumKeyLength {
		return Parameters{}, nil, nil, fmt.Errorf("%w: key length %d", ErrMalformedHash, len(key))
	}

	parameters.SaltLength = uint32(len(salt)) //nolint:gosec // bounded by the decoded string length
	parameters.KeyLength = uint32(len(key))   //nolint:gosec // bounded by maximumKeyLength above
	return parameters, salt, key, nil
}
