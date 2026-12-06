package accesstoken

import (
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"

	basetoken "github.com/baseveo/baseveo-go/accesstoken"
)

// jwksMaxAge lets clients cache the key set well within one access token lifetime, so that a
// key removed after a rotation stops being trusted soon after.
const jwksMaxAge = "300"

// JWKSHandler publishes the accepted public keys as a JSON Web Key Set, for third parties that
// verify tokens themselves.
func JWKSHandler(issuer *Issuer) http.Handler {
	return http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		keys := make([]basetoken.JWK, 0, len(issuer.PublicKeys()))
		for _, key := range issuer.PublicKeys() {
			keys = append(keys, key.JWK())
		}
		body, err := json.Marshal(struct {
			Keys []basetoken.JWK `json:"keys"`
		}{Keys: keys})
		if err != nil {
			slog.ErrorContext(request.Context(), "encode JWKS", "error", err)
			writer.WriteHeader(http.StatusInternalServerError)
			return
		}
		writer.Header().Set("Content-Type", "application/json")
		writer.Header().Set("Cache-Control", "public, max-age="+jwksMaxAge)
		if _, err := writer.Write(body); err != nil {
			slog.WarnContext(request.Context(), "JWKS response not written", "error", err)
		}
	})
}

// WriteNewKey generates a signing key from random (crypto/rand.Reader in production) and
// prints it as environment variables: JWT_SIGNING_KEY for auth, JWT_PUBLIC_KEYS for the
// services that verify tokens.
func WriteNewKey(writer io.Writer, random io.Reader) error {
	key, err := basetoken.GenerateKey(random)
	if err != nil {
		return err
	}
	if _, err := fmt.Fprintf(writer, "JWT_SIGNING_KEY=%s\nJWT_PUBLIC_KEYS=%s\n", key.Encode(), key.Public().Encode()); err != nil {
		return fmt.Errorf("print key: %w", err)
	}
	return nil
}
