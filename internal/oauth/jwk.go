package oauth

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"strings"

	"github.com/golang-jwt/jwt/v5"
)

// minimumRSABits refuses RSA keys too short to sign ID tokens safely.
const minimumRSABits = 2048

// jsonWebKey is a provider's public signing key, read from its JWK Set (RFC 7517).
type jsonWebKey struct {
	id string
	// algorithm is the key's "alg", empty when the provider does not restrict it.
	algorithm string
	// families are the algorithm prefixes the key type can verify: RS and PS, ES, or EdDSA.
	families []string
	key      jwt.VerificationKey
}

// parseKeySet keeps the signature keys it can use and skips the others, such as encryption keys
// or key types this service does not know: one unusable key must not hide the rest.
func parseKeySet(rawKeys []json.RawMessage) []jsonWebKey {
	keys := []jsonWebKey{}
	for _, raw := range rawKeys {
		key, err := parseKey(raw)
		if err == nil {
			keys = append(keys, key)
		}
	}
	return keys
}

func parseKey(raw json.RawMessage) (jsonWebKey, error) {
	var fields struct {
		KeyType   string `json:"kty"`
		Use       string `json:"use"`
		KeyID     string `json:"kid"`
		Algorithm string `json:"alg"`
		Curve     string `json:"crv"`
		N         string `json:"n"`
		E         string `json:"e"`
		X         string `json:"x"`
		Y         string `json:"y"`
	}
	if err := json.Unmarshal(raw, &fields); err != nil {
		return jsonWebKey{}, fmt.Errorf("decode key: %w", err)
	}
	if fields.Use != "" && fields.Use != "sig" {
		return jsonWebKey{}, fmt.Errorf("key %q is for %q, not signatures", fields.KeyID, fields.Use)
	}
	key := jsonWebKey{id: fields.KeyID, algorithm: fields.Algorithm}

	switch fields.KeyType {
	case "RSA":
		modulus, err := decodeBigInt(fields.N)
		if err != nil {
			return jsonWebKey{}, err
		}
		exponent, err := decodeBigInt(fields.E)
		if err != nil {
			return jsonWebKey{}, err
		}
		if modulus.BitLen() < minimumRSABits || !exponent.IsInt64() || exponent.Int64() < 3 || exponent.Int64() > 1<<31-1 {
			return jsonWebKey{}, fmt.Errorf("RSA key %q is too weak or malformed", fields.KeyID)
		}
		key.families, key.key = []string{"RS", "PS"}, &rsa.PublicKey{N: modulus, E: int(exponent.Int64())}
	case "EC":
		curve, err := namedCurve(fields.Curve)
		if err != nil {
			return jsonWebKey{}, err
		}
		x, err := decodeBigInt(fields.X)
		if err != nil {
			return jsonWebKey{}, err
		}
		y, err := decodeBigInt(fields.Y)
		if err != nil {
			return jsonWebKey{}, err
		}
		publicKey, err := ecdsaPublicKey(curve, x, y)
		if err != nil {
			return jsonWebKey{}, err
		}
		key.families, key.key = []string{"ES"}, publicKey
	case "OKP":
		if fields.Curve != "Ed25519" {
			return jsonWebKey{}, fmt.Errorf("unsupported OKP curve %q", fields.Curve)
		}
		x, err := base64.RawURLEncoding.DecodeString(fields.X)
		if err != nil || len(x) != ed25519.PublicKeySize {
			return jsonWebKey{}, errors.New("malformed Ed25519 key")
		}
		key.families, key.key = []string{"EdDSA"}, ed25519.PublicKey(x)
	default:
		return jsonWebKey{}, fmt.Errorf("unsupported key type %q", fields.KeyType)
	}
	return key, nil
}

// matchingKeys are the keys that may verify a token signed with algorithm under keyID. A token
// without a key ID may have been signed by any key of the right type.
func matchingKeys(keys []jsonWebKey, keyID, algorithm string) []jwt.VerificationKey {
	matches := []jwt.VerificationKey{}
	for _, key := range keys {
		if keyID != "" && key.id != keyID {
			continue
		}
		if key.algorithm != "" && key.algorithm != algorithm {
			continue
		}
		for _, family := range key.families {
			if strings.HasPrefix(algorithm, family) {
				matches = append(matches, key.key)
				break
			}
		}
	}
	return matches
}

func namedCurve(name string) (elliptic.Curve, error) {
	switch name {
	case "P-256":
		return elliptic.P256(), nil
	case "P-384":
		return elliptic.P384(), nil
	case "P-521":
		return elliptic.P521(), nil
	default:
		return nil, fmt.Errorf("unsupported EC curve %q", name)
	}
}

// ecdsaPublicKey builds the key through its uncompressed encoding, which crypto/ecdh checks to be
// on the curve: a point off the curve would open invalid-curve attacks.
func ecdsaPublicKey(curve elliptic.Curve, x, y *big.Int) (*ecdsa.PublicKey, error) {
	size := (curve.Params().BitSize + 7) / 8
	if x.Sign() < 0 || y.Sign() < 0 || len(x.Bytes()) > size || len(y.Bytes()) > size {
		return nil, errors.New("malformed EC key")
	}
	encoded := make([]byte, 1+2*size)
	encoded[0] = 4
	x.FillBytes(encoded[1 : 1+size])
	y.FillBytes(encoded[1+size:])
	publicKey, err := ecdsa.ParseUncompressedPublicKey(curve, encoded)
	if err != nil {
		return nil, fmt.Errorf("EC key is not on its curve: %w", err)
	}
	return publicKey, nil
}

func decodeBigInt(encoded string) (*big.Int, error) {
	bytes, err := base64.RawURLEncoding.DecodeString(encoded)
	if err != nil || len(bytes) == 0 {
		return nil, errors.New("malformed key parameter")
	}
	return new(big.Int).SetBytes(bytes), nil
}
