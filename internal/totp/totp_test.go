package totp_test

import (
	"bytes"
	"encoding/base64"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/baseveo/baseveo-auth/internal/totp"
)

// rfcSecret is the SHA-1 secret of the test vectors in RFC 6238, appendix B.
var rfcSecret = []byte("12345678901234567890")

func TestCodeMatchesTheVectorsOfRFC6238(t *testing.T) {
	tests := []struct {
		name string
		at   time.Time
		code string
	}{
		{name: "59 seconds after the epoch", at: time.Unix(59, 0), code: "287082"},
		{name: "2005", at: time.Unix(1111111109, 0), code: "081804"},
		{name: "2009", at: time.Unix(1234567890, 0), code: "005924"},
		{name: "2033", at: time.Unix(2000000000, 0), code: "279037"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			assert.Equal(t, test.code, totp.Code(rfcSecret, totp.Step(test.at)))
		})
	}
}

func TestMatch(t *testing.T) {
	now := time.Unix(1234567890, 0)
	current := totp.Step(now)
	tests := []struct {
		name         string
		code         string
		lastUsedStep int64
		wantStep     int64
		wantMatch    bool
	}{
		{name: "accepts the current code", code: totp.Code(rfcSecret, current), wantStep: current, wantMatch: true},
		{name: "accepts the previous code of a slow user", code: totp.Code(rfcSecret, current-1), wantStep: current - 1, wantMatch: true},
		{name: "accepts the next code of a phone ahead of time", code: totp.Code(rfcSecret, current+1), wantStep: current + 1, wantMatch: true},
		{name: "refuses a code two periods old", code: totp.Code(rfcSecret, current-2)},
		{name: "refuses a code already accepted", code: totp.Code(rfcSecret, current), lastUsedStep: current},
		{name: "refuses an older code once a newer one was accepted", code: totp.Code(rfcSecret, current-1), lastUsedStep: current},
		{name: "refuses a code of the wrong length", code: "12345"},
		{name: "refuses a wrong code", code: "000000"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			step, matched := totp.Match(rfcSecret, test.code, now, test.lastUsedStep)

			assert.Equal(t, test.wantMatch, matched)
			assert.Equal(t, test.wantStep, step)
		})
	}
}

func TestNewSecretDrawsOneHundredAndSixtyBits(t *testing.T) {
	secret, err := totp.NewSecret(bytes.NewReader(bytes.Repeat([]byte{7}, 64)))

	require.NoError(t, err)
	assert.Equal(t, bytes.Repeat([]byte{7}, totp.SecretBytes), secret)
}

func TestURIDescribesTheFactorForAuthenticatorApps(t *testing.T) {
	uri := totp.URI("My App", "ada@example.com", rfcSecret)

	parsed, err := url.Parse(uri)
	require.NoError(t, err)
	assert.Equal(t, "otpauth", parsed.Scheme)
	assert.Equal(t, "totp", parsed.Host)
	assert.Equal(t, "/My App:ada@example.com", parsed.Path)
	assert.Equal(t, url.Values{
		"secret": {"GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"}, "issuer": {"My App"},
		"algorithm": {"SHA1"}, "digits": {"6"}, "period": {"30"},
	}, parsed.Query())
	assert.NotContains(t, uri, "+")
}

func TestQRCodeSVGIsAnImageDataURI(t *testing.T) {
	uri, err := totp.QRCodeSVG("otpauth://totp/ada?secret=ABC")

	require.NoError(t, err)
	encoded, found := strings.CutPrefix(uri, "data:image/svg+xml;base64,")
	require.True(t, found)
	svg, err := base64.StdEncoding.DecodeString(encoded)
	require.NoError(t, err)
	assert.True(t, strings.HasPrefix(string(svg), "<svg "))
}
