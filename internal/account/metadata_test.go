package account_test

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/baseveo/baseveo-auth/internal/account"
)

func TestMergingMetadataReplacesSentKeysAndRemovesNullOnes(t *testing.T) {
	current := account.Metadata{"name": json.RawMessage(`"Alice"`), "lang": json.RawMessage(`"fr"`), "theme": json.RawMessage(`"dark"`)}

	merged := current.Merged(account.Metadata{"lang": json.RawMessage(`"en"`), "theme": json.RawMessage(`null`)})

	assert.Equal(t, account.Metadata{"name": json.RawMessage(`"Alice"`), "lang": json.RawMessage(`"en"`)}, merged)
}

func TestMergingMetadataLeavesTheCurrentObjectAsItWas(t *testing.T) {
	current := account.Metadata{"name": json.RawMessage(`"Alice"`)}

	current.Merged(account.Metadata{"name": json.RawMessage(`null`)})

	assert.Equal(t, account.Metadata{"name": json.RawMessage(`"Alice"`)}, current)
}

func TestSignUpDataBecomesTheUsersMetadataAndReachesTheToken(t *testing.T) {
	fixture := newFixture(t)

	result, err := fixture.service.SignUp(t.Context(), aliceEmail, alicePassword, account.Metadata{"name": json.RawMessage(`"Alice"`)}, "")

	require.NoError(t, err)
	assert.Equal(t, account.Metadata{"name": json.RawMessage(`"Alice"`)}, result.Session.User.UserMetadata)
	claims, err := fixture.accessTokens.Verify(result.Session.AccessToken)
	require.NoError(t, err)
	assert.JSONEq(t, `{"name":"Alice"}`, marshal(t, claims.UserMetadata))
	assert.JSONEq(t, `{"provider":"email","providers":["email"]}`, marshal(t, claims.AppMetadata))
}

func TestSignUpRefusesMetadataOverFourKibibytes(t *testing.T) {
	fixture := newFixture(t)
	oversized := account.Metadata{"bio": json.RawMessage(`"` + strings.Repeat("a", 4096) + `"`)}

	_, err := fixture.service.SignUp(t.Context(), aliceEmail, alicePassword, oversized, "")

	var metadataError *account.MetadataError
	require.ErrorAs(t, err, &metadataError)
	assert.Equal(t, account.MetadataError{Field: "data", Reason: "metadata_too_large", Message: metadataError.Message}, *metadataError)
}

func TestTheProvidersOfAUserGrowWithEachNewWayToSignIn(t *testing.T) {
	fixture := newFixture(t)
	signedIn, err := fixture.signUp(t, aliceEmail, alicePassword)
	require.NoError(t, err)

	updated, err := fixture.store.RecordSignIn(t.Context(), signedIn.User.ID, "github", fixture.clock.Now())

	require.NoError(t, err)
	assert.JSONEq(t, `{"provider":"email","providers":["email","github"]}`, marshal(t, updated.AppMetadata))
}

func marshal(t *testing.T, value any) string {
	t.Helper()
	encoded, err := json.Marshal(value)
	require.NoError(t, err)
	return string(encoded)
}
