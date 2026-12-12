package account_test

import (
	"encoding/json"
	"math/rand/v2"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/baseveo/baseveo-auth/internal/accesstoken"
	"github.com/baseveo/baseveo-auth/internal/account"
	basetoken "github.com/baseveo/baseveo-go/accesstoken"
)

// accessTokenBudget is the largest access token allowed: the
// "Authorization: Bearer " line then fits in nginx's default 8 KB header buffer, with room to spare.
const accessTokenBudget = 7936

// paddedMetadata returns metadata with a "padding" key added whose string value makes the whole
// object exactly size bytes in compact JSON.
func paddedMetadata(t *testing.T, metadata account.Metadata, size int) account.Metadata {
	t.Helper()
	padded := metadata.Merged(account.Metadata{"padding": json.RawMessage(`""`)})
	encoded, err := json.Marshal(padded)
	require.NoError(t, err)
	require.LessOrEqual(t, len(encoded), size)
	padded["padding"] = json.RawMessage(`"` + strings.Repeat("a", size-len(encoded)) + `"`)
	encoded, err = json.Marshal(padded)
	require.NoError(t, err)
	require.Len(t, encoded, size)
	return padded
}

func TestTheLargestAccessTokenFitsTheBudget(t *testing.T) {
	signingKey, err := basetoken.GenerateKey(rand.NewChaCha8([32]byte{9}))
	require.NoError(t, err)
	signedAt := time.Date(2026, time.December, 12, 10, 0, 0, 0, time.UTC)
	issuer, err := accesstoken.NewIssuer(signingKey, nil, strings.Repeat("i", 100), testAccessTokenLifetime, func() time.Time { return signedAt })
	require.NoError(t, err)
	// The longest address auth accepts: 254 characters.
	longestEmail := strings.Repeat("a", 64) + "@" + strings.Repeat("b", 185) + ".com"
	providers := account.Metadata{
		"provider":  json.RawMessage(`"email"`),
		"providers": json.RawMessage(`["email","google","github","apple","microsoft"]`),
	}
	everyMethod := []accesstoken.Method{
		{Method: account.MethodPassword, Timestamp: signedAt.Unix()},
		{Method: account.MethodOTP, Timestamp: signedAt.Unix()},
		{Method: account.MethodMagicLink, Timestamp: signedAt.Unix()},
		{Method: account.MethodOAuth, Timestamp: signedAt.Unix()},
		{Method: account.MethodAnonymous, Timestamp: signedAt.Unix()},
		{Method: account.MethodTOTP, Timestamp: signedAt.Unix()},
		{Method: account.MethodRecoveryCode, Timestamp: signedAt.Unix()},
	}
	subject := accesstoken.Subject{
		UserID:       "6f1c2b9e-3d4a-4c5b-8e7f-9a0b1c2d3e4f",
		Email:        longestEmail,
		SessionID:    "0a1b2c3d-4e5f-4a6b-9c7d-8e9f0a1b2c3d",
		UserMetadata: paddedMetadata(t, account.Metadata{}, account.MaximumUserMetadataBytes),
		AppMetadata:  paddedMetadata(t, providers, account.MaximumAppMetadataBytes),
		AAL:          account.AAL2,
		Methods:      everyMethod,
	}

	token, err := issuer.Issue(subject)

	require.NoError(t, err)
	assert.LessOrEqual(t, len(token.Value), accessTokenBudget, "a claim added to the token must fit the 7,936-byte budget")
}
