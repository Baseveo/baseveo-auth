package accesstoken_test

import (
	"bytes"
	"encoding/json"
	"math/rand/v2"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/baseveo/baseveo-auth/internal/accesstoken"
	basetoken "github.com/baseveo/baseveo-go/accesstoken"
)

type jwksBody struct {
	Keys []basetoken.JWK `json:"keys"`
}

func TestJWKSPublishesEveryAcceptedPublicKey(t *testing.T) {
	key := signingKey(t, 1)
	previous := signingKey(t, 2).Public()
	handler := accesstoken.JWKSHandler(newIssuer(t, key, issuer, issuedAt, previous))
	recorder := httptest.NewRecorder()

	handler.ServeHTTP(recorder, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/.well-known/jwks.json", nil))

	require.Equal(t, http.StatusOK, recorder.Code)
	assert.Equal(t, "application/json", recorder.Header().Get("Content-Type"))
	var body jwksBody
	require.NoError(t, json.Unmarshal(recorder.Body.Bytes(), &body))
	assert.Equal(t, []basetoken.JWK{key.Public().JWK(), previous.JWK()}, body.Keys)
}

// A cached key set must not outlive a rotation: a removed key stops being trusted after
// one access token lifetime.
func TestJWKSMayBeCachedForFiveMinutes(t *testing.T) {
	handler := accesstoken.JWKSHandler(newIssuer(t, signingKey(t, 1), issuer, issuedAt))
	recorder := httptest.NewRecorder()

	handler.ServeHTTP(recorder, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/.well-known/jwks.json", nil))

	assert.Equal(t, "public, max-age=300", recorder.Header().Get("Cache-Control"))
}

func TestWriteNewKeyPrintsAMatchingKeyPair(t *testing.T) {
	var output bytes.Buffer

	err := accesstoken.WriteNewKey(&output, rand.NewChaCha8([32]byte{1}))

	require.NoError(t, err)
	lines := strings.Split(strings.TrimSpace(output.String()), "\n")
	require.Len(t, lines, 2)
	privateText, privateFound := strings.CutPrefix(lines[0], "JWT_SIGNING_KEY=")
	publicText, publicFound := strings.CutPrefix(lines[1], "JWT_PUBLIC_KEYS=")
	require.True(t, privateFound)
	require.True(t, publicFound)
	private, err := basetoken.ParsePrivateKey(privateText)
	require.NoError(t, err)
	assert.Equal(t, private.Public().Encode(), publicText)
}
