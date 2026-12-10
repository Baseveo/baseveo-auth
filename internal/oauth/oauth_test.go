package oauth_test

import (
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/baseveo/baseveo-auth/internal/oauth"
)

const callbackURL = "https://api.example.com/auth/v1/callback"

var testCredentials = oauth.Credentials{ClientID: "client-id", ClientSecret: "client-secret"}

var testExchange = oauth.CodeExchange{Code: "provider-code", CodeVerifier: "our-verifier", RedirectURI: callbackURL}

var testEndpoints = oauth.Endpoints{ //nolint:gosec // G101: the Token field holds a test endpoint URL, not a credential
	Authorization: "https://provider.example.com/authorize",
	Token:         "https://provider.example.com/token",
	Profile:       "https://provider.example.com/profile",
	Emails:        "https://provider.example.com/emails",
}

// fakeProvider answers each endpoint with a fixed status and body, and records the requests.
type fakeProvider struct {
	mutex     sync.Mutex
	responses map[string]fakeResponse
	requests  []*http.Request
	forms     []url.Values
}

type fakeResponse struct {
	status int
	body   string
}

func (provider *fakeProvider) RoundTrip(request *http.Request) (*http.Response, error) {
	provider.mutex.Lock()
	defer provider.mutex.Unlock()
	form := url.Values{}
	if request.Body != nil {
		body, err := io.ReadAll(request.Body)
		if err != nil {
			return nil, err
		}
		form, err = url.ParseQuery(string(body))
		if err != nil {
			return nil, err
		}
	}
	provider.requests = append(provider.requests, request)
	provider.forms = append(provider.forms, form)
	response := provider.responses[request.URL.Path]
	return &http.Response{
		StatusCode: response.status,
		Body:       io.NopCloser(strings.NewReader(response.body)),
		Header:     http.Header{},
		Request:    request,
	}, nil
}

// set changes the answer of one endpoint, as when the provider rotates its keys.
func (provider *fakeProvider) set(path string, response fakeResponse) {
	provider.mutex.Lock()
	defer provider.mutex.Unlock()
	provider.responses[path] = response
}

// requestsTo counts the requests made to one endpoint.
func (provider *fakeProvider) requestsTo(path string) int {
	provider.mutex.Lock()
	defer provider.mutex.Unlock()
	count := 0
	for _, request := range provider.requests {
		if request.URL.Path == path {
			count++
		}
	}
	return count
}

func newClient(responses map[string]fakeResponse) (*http.Client, *fakeProvider) {
	provider := &fakeProvider{responses: responses}
	return &http.Client{Transport: provider}, provider
}

func TestAuthorizationURLCarriesTheStateAndThePKCEChallenge(t *testing.T) {
	client, _ := newClient(nil)
	provider := oauth.NewGitHub(testCredentials, testEndpoints, client)

	authorizationURL, err := provider.AuthorizationURL(t.Context(), oauth.AuthorizationRequest{
		State: "the-state", CodeChallenge: "the-challenge", RedirectURI: callbackURL,
	})

	require.NoError(t, err)
	parsed, err := url.Parse(authorizationURL)
	require.NoError(t, err)
	assert.Equal(t, "provider.example.com", parsed.Host)
	assert.Equal(t, url.Values{
		"client_id":             {"client-id"},
		"redirect_uri":          {callbackURL},
		"response_type":         {"code"},
		"scope":                 {"read:user user:email"},
		"state":                 {"the-state"},
		"code_challenge":        {"the-challenge"},
		"code_challenge_method": {"S256"},
	}, parsed.Query())
}

func TestGoogleExchangeReadsTheProfileWithTheAccessToken(t *testing.T) {
	client, fake := newClient(map[string]fakeResponse{
		"/token":   {status: http.StatusOK, body: `{"access_token":"provider-token"}`},
		"/profile": {status: http.StatusOK, body: `{"sub":"1234","email":"bob@example.com","email_verified":true}`},
	})
	provider := oauth.NewGoogle(testCredentials, testEndpoints, client)

	profile, err := provider.Exchange(t.Context(), testExchange)

	require.NoError(t, err)
	assert.Equal(t, oauth.Profile{ID: "1234", Email: "bob@example.com", EmailVerified: true}, profile)
	require.Len(t, fake.requests, 2)
	assert.Equal(t, "provider-code", fake.forms[0].Get("code"))
	assert.Equal(t, "our-verifier", fake.forms[0].Get("code_verifier"))
	assert.Equal(t, "client-secret", fake.forms[0].Get("client_secret"))
	assert.Equal(t, callbackURL, fake.forms[0].Get("redirect_uri"))
	assert.Equal(t, "Bearer provider-token", fake.requests[1].Header.Get("Authorization"))
}

func TestGitHubExchangeTakesThePrimaryAddress(t *testing.T) {
	client, _ := newClient(map[string]fakeResponse{
		"/token":   {status: http.StatusOK, body: `{"access_token":"provider-token"}`},
		"/profile": {status: http.StatusOK, body: `{"id":42,"email":"public@example.com"}`},
		"/emails": {status: http.StatusOK, body: `[
			{"email":"other@example.com","primary":false,"verified":true},
			{"email":"bob@example.com","primary":true,"verified":false}
		]`},
	})
	provider := oauth.NewGitHub(testCredentials, testEndpoints, client)

	profile, err := provider.Exchange(t.Context(), testExchange)

	require.NoError(t, err)
	assert.Equal(t, oauth.Profile{ID: "42", Email: "bob@example.com", EmailVerified: false}, profile)
}

func TestExchangeFailsWhenTheProviderGivesNoAccessToken(t *testing.T) {
	tests := []struct {
		name  string
		token fakeResponse
	}{
		{name: "error in a successful answer", token: fakeResponse{status: http.StatusOK, body: `{"error":"bad_verification_code"}`}},
		{name: "error status", token: fakeResponse{status: http.StatusBadRequest, body: `{"error":"invalid_grant"}`}},
		{name: "not JSON", token: fakeResponse{status: http.StatusOK, body: `access_token=abc`}},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			client, _ := newClient(map[string]fakeResponse{"/token": test.token})
			provider := oauth.NewGitHub(testCredentials, testEndpoints, client)

			_, err := provider.Exchange(t.Context(), testExchange)

			require.Error(t, err)
		})
	}
}

func TestExchangeFailsWithoutAnAccountID(t *testing.T) {
	client, _ := newClient(map[string]fakeResponse{
		"/token":   {status: http.StatusOK, body: `{"access_token":"provider-token"}`},
		"/profile": {status: http.StatusOK, body: `{"email":"bob@example.com","email_verified":true}`},
	})
	provider := oauth.NewGoogle(testCredentials, testEndpoints, client)

	_, err := provider.Exchange(t.Context(), testExchange)

	require.ErrorContains(t, err, "no account ID")
}
