package account_test

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/baseveo/baseveo-auth/internal/account"
	"github.com/baseveo/baseveo-auth/internal/oauth"
)

func TestStartOAuthSendsTheBrowserToTheProviderWithItsOwnPKCE(t *testing.T) {
	fixture, _ := newFixtureWithOAuth(t)

	providerURL, err := fixture.service.StartOAuth(t.Context(), account.OAuthStart{
		Provider: "github", CodeChallenge: testCodeChallenge, CodeChallengeMethod: "S256",
	})

	require.NoError(t, err)
	parsed, err := url.Parse(providerURL)
	require.NoError(t, err)
	assert.Equal(t, "provider.example.com", parsed.Host)
	assert.NotEmpty(t, parsed.Query().Get("state"))
	assert.Equal(t, testCallbackURL, parsed.Query().Get("redirect_uri"))
	assert.NotEqual(t, testCodeChallenge, parsed.Query().Get("code_challenge"))
}

func TestStartOAuthRejectsBadRequests(t *testing.T) {
	tests := []struct {
		name          string
		start         account.OAuthStart
		expectedError error
	}{
		{name: "unknown provider", start: account.OAuthStart{Provider: "myspace", CodeChallenge: testCodeChallenge, CodeChallengeMethod: "S256"}, expectedError: account.ErrUnknownProvider},
		{name: "plain PKCE method", start: account.OAuthStart{Provider: "github", CodeChallenge: testCodeChallenge, CodeChallengeMethod: "plain"}, expectedError: account.ErrInvalidCodeChallenge},
		{name: "missing challenge", start: account.OAuthStart{Provider: "github", CodeChallengeMethod: "S256"}, expectedError: account.ErrInvalidCodeChallenge},
		{name: "redirect to another site", start: account.OAuthStart{Provider: "github", RedirectTo: "https://evil.example.net/steal", CodeChallenge: testCodeChallenge, CodeChallengeMethod: "S256"}, expectedError: account.ErrRedirectNotAllowed},
		{name: "redirect to a lookalike host", start: account.OAuthStart{Provider: "github", RedirectTo: "https://app.example.com.evil.net/", CodeChallenge: testCodeChallenge, CodeChallengeMethod: "S256"}, expectedError: account.ErrRedirectNotAllowed},
		{name: "redirect over plain http", start: account.OAuthStart{Provider: "github", RedirectTo: "http://app.example.com/", CodeChallenge: testCodeChallenge, CodeChallengeMethod: "S256"}, expectedError: account.ErrRedirectNotAllowed},
		{name: "redirect with credentials", start: account.OAuthStart{Provider: "github", RedirectTo: "https://user@app.example.com/", CodeChallenge: testCodeChallenge, CodeChallengeMethod: "S256"}, expectedError: account.ErrRedirectNotAllowed},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			fixture, _ := newFixtureWithOAuth(t)

			_, err := fixture.service.StartOAuth(t.Context(), test.start)

			require.ErrorIs(t, err, test.expectedError)
		})
	}
}

func TestOAuthReturnsTheCodeToAnAdditionalRedirectOrigin(t *testing.T) {
	fixture, _ := newFixtureWithOAuth(t)
	providerURL, err := fixture.service.StartOAuth(t.Context(), account.OAuthStart{
		Provider: "github", RedirectTo: "http://localhost:3000/after-sign-in", CodeChallenge: testCodeChallenge, CodeChallengeMethod: "S256",
	})
	require.NoError(t, err)
	parsed, err := url.Parse(providerURL)
	require.NoError(t, err)

	applicationURL, err := fixture.service.FinishOAuth(t.Context(), account.OAuthCallback{State: parsed.Query().Get("state"), Code: "provider-code"})

	require.NoError(t, err)
	assert.Contains(t, applicationURL, "http://localhost:3000/after-sign-in?code=")
}

func TestOAuthReturnsTheCodeToANativeApplication(t *testing.T) {
	tests := []struct {
		name        string
		redirectTo  string
		expectedURL string
	}{
		{name: "the allowed address", redirectTo: "myapp://auth/callback", expectedURL: "myapp://auth/callback?code="},
		{name: "below the allowed address, with a query", redirectTo: "myapp://auth/callback/done?next=%2Fhome", expectedURL: "myapp://auth/callback/done?code="},
		{name: "scheme in capitals", redirectTo: "MyApp://auth/callback", expectedURL: "myapp://auth/callback?code="},
		{name: "reverse domain scheme", redirectTo: "com.example.app:/oauth", expectedURL: "com.example.app:/oauth?code="},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			fixture, _ := newFixtureWithOAuth(t)
			providerURL, err := fixture.service.StartOAuth(t.Context(), account.OAuthStart{
				Provider: "github", RedirectTo: test.redirectTo, CodeChallenge: testCodeChallenge, CodeChallengeMethod: "S256",
			})
			require.NoError(t, err)
			parsed, err := url.Parse(providerURL)
			require.NoError(t, err)

			applicationURL, err := fixture.service.FinishOAuth(t.Context(), account.OAuthCallback{State: parsed.Query().Get("state"), Code: "provider-code"})

			require.NoError(t, err)
			assert.True(t, strings.HasPrefix(applicationURL, test.expectedURL), applicationURL)
		})
	}
}

func TestOAuthRefusesNativeAddressesOutsideTheAllowedOnes(t *testing.T) {
	tests := []string{
		"otherapp://auth/callback",
		"myapp://other/callback",
		"myapp://auth/other",
		"myapp:auth/callback",
		"myapp://user@auth/callback",
		"com.example.app:/other",
		"com.example.other:/oauth",
		"javascript://auth/callback",
	}

	for _, redirectTo := range tests {
		t.Run(redirectTo, func(t *testing.T) {
			fixture, _ := newFixtureWithOAuth(t)

			_, err := fixture.service.StartOAuth(t.Context(), account.OAuthStart{
				Provider: "github", RedirectTo: redirectTo, CodeChallenge: testCodeChallenge, CodeChallengeMethod: "S256",
			})

			require.ErrorIs(t, err, account.ErrRedirectNotAllowed)
		})
	}
}

func TestOAuthErrorsAlsoGoBackToTheNativeApplication(t *testing.T) {
	fixture, provider := newFixtureWithOAuth(t)
	provider.err = errors.New("provider down")
	providerURL, err := fixture.service.StartOAuth(t.Context(), account.OAuthStart{
		Provider: "github", RedirectTo: mobileAppCallback, CodeChallenge: testCodeChallenge, CodeChallengeMethod: "S256",
	})
	require.NoError(t, err)
	parsed, err := url.Parse(providerURL)
	require.NoError(t, err)

	_, err = fixture.service.FinishOAuth(t.Context(), account.OAuthCallback{State: parsed.Query().Get("state"), Code: "provider-code"})

	var oauthError *account.OAuthError
	require.ErrorAs(t, err, &oauthError)
	assert.Equal(t, "myapp://auth/callback?error=server_error", oauthError.RedirectURL)
}

func TestCallbackEndpointRedirectsToANativeApplication(t *testing.T) {
	fixture, _ := newFixtureWithOAuth(t)
	client := newAPIClientFromFixture(t, fixture)
	providerURL, err := fixture.service.StartOAuth(t.Context(), account.OAuthStart{
		Provider: "github", RedirectTo: mobileAppCallback, CodeChallenge: testCodeChallenge, CodeChallengeMethod: "S256",
	})
	require.NoError(t, err)
	parsed, err := url.Parse(providerURL)
	require.NoError(t, err)

	recorder := client.send(http.MethodGet, "/callback?code=provider-code&state="+parsed.Query().Get("state"), "", "")

	assert.Equal(t, http.StatusFound, recorder.Code)
	assert.True(t, strings.HasPrefix(recorder.Header().Get("Location"), "myapp://auth/callback?code="), recorder.Header().Get("Location"))
}

func TestFinishOAuthSendsTheProviderOurOwnVerifierAndCallback(t *testing.T) {
	fixture, provider := newFixtureWithOAuth(t)

	finishOAuth(t, fixture)

	require.Len(t, provider.codeVerifiers, 1)
	assert.NotEqual(t, testCodeVerifier, provider.codeVerifiers[0])
	assert.Equal(t, []string{testCallbackURL}, provider.redirectURIs)
}

func TestFinishOAuthSendsTheProviderTheNonceOfItsOwnSignIn(t *testing.T) {
	fixture, provider := newFixtureWithOAuth(t)
	firstURL, err := fixture.service.StartOAuth(t.Context(), account.OAuthStart{Provider: "github", CodeChallenge: testCodeChallenge, CodeChallengeMethod: "S256"})
	require.NoError(t, err)
	secondURL, err := fixture.service.StartOAuth(t.Context(), account.OAuthStart{Provider: "github", CodeChallenge: testCodeChallenge, CodeChallengeMethod: "S256"})
	require.NoError(t, err)
	first, err := url.Parse(firstURL)
	require.NoError(t, err)
	second, err := url.Parse(secondURL)
	require.NoError(t, err)

	_, err = fixture.service.FinishOAuth(t.Context(), account.OAuthCallback{State: second.Query().Get("state"), Code: "provider-code"})

	require.NoError(t, err)
	assert.NotEmpty(t, first.Query().Get("nonce"))
	assert.NotEqual(t, first.Query().Get("nonce"), second.Query().Get("nonce"))
	assert.Equal(t, []string{second.Query().Get("nonce")}, provider.nonces)
}

func TestStartOAuthFailsWhenTheProviderCannotBuildItsURL(t *testing.T) {
	fixture, provider := newFixtureWithOAuth(t)
	provider.authorizationErr = errors.New("discovery document unreachable")

	_, err := fixture.service.StartOAuth(t.Context(), account.OAuthStart{Provider: "github", CodeChallenge: testCodeChallenge, CodeChallengeMethod: "S256"})

	require.ErrorContains(t, err, "discovery document unreachable")
}

func TestOAuthSignInCreatesAConfirmedPasswordlessUser(t *testing.T) {
	fixture, _ := newFixtureWithOAuth(t)
	authCode := finishOAuth(t, fixture)

	signedIn, err := fixture.service.ExchangeAuthCode(t.Context(), authCode, testCodeVerifier)

	require.NoError(t, err)
	assert.Equal(t, bobEmail, signedIn.User.Email)
	assert.False(t, signedIn.User.EmailConfirmedAt.IsZero())
	_, err = fixture.service.SignInWithPassword(t.Context(), bobEmail, "")
	require.ErrorIs(t, err, account.ErrInvalidCredentials)
}

func TestOAuthSignInFindsTheSameUserNextTime(t *testing.T) {
	fixture, _ := newFixtureWithOAuth(t)
	first, err := fixture.service.ExchangeAuthCode(t.Context(), finishOAuth(t, fixture), testCodeVerifier)
	require.NoError(t, err)

	second, err := fixture.service.ExchangeAuthCode(t.Context(), finishOAuth(t, fixture), testCodeVerifier)

	require.NoError(t, err)
	assert.Equal(t, first.User.ID, second.User.ID)
}

func TestOAuthSignInLinksAnExistingConfirmedAccountAndKeepsItsPassword(t *testing.T) {
	fixture, _ := newFixtureWithOAuth(t)
	existing, err := fixture.service.CreateUser(t.Context(), bobEmail, alicePassword)
	require.NoError(t, err)

	signedIn, err := fixture.service.ExchangeAuthCode(t.Context(), finishOAuth(t, fixture), testCodeVerifier)

	require.NoError(t, err)
	assert.Equal(t, existing.ID, signedIn.User.ID)
	_, err = fixture.service.SignInWithPassword(t.Context(), bobEmail, alicePassword)
	require.NoError(t, err)
}

func TestOAuthSignInLocksOutWhoeverRegisteredTheAddressFirst(t *testing.T) {
	fixture, _ := newFixtureWithOAuth(t)
	attacker, err := fixture.signUp(t, bobEmail, "the attacker's password")
	require.NoError(t, err)
	attackerClaims, err := fixture.accessTokens.Verify(attacker.AccessToken)
	require.NoError(t, err)

	_, err = fixture.service.ExchangeAuthCode(t.Context(), finishOAuth(t, fixture), testCodeVerifier)

	require.NoError(t, err)
	assert.True(t, fixture.store.sessionRevoked(attackerClaims.SessionID))
	_, err = fixture.service.SignInWithPassword(t.Context(), bobEmail, "the attacker's password")
	require.ErrorIs(t, err, account.ErrInvalidCredentials)
}

func TestOAuthSignInWithAnUnverifiedAddressGoesBackWithAnError(t *testing.T) {
	fixture, provider := newFixtureWithOAuth(t)
	provider.profile = oauth.Profile{ID: "42", Email: bobEmail, EmailVerified: false}

	_, err := fixture.service.FinishOAuth(t.Context(), account.OAuthCallback{State: startOAuth(t, fixture), Code: "provider-code"})

	var oauthError *account.OAuthError
	require.ErrorAs(t, err, &oauthError)
	assert.Equal(t, account.OAuthEmailNotVerified, oauthError.Code)
	assert.Equal(t, "https://app.example.com/auth/callback?error=email_not_verified&lang=fr", oauthError.RedirectURL)
}

func TestOAuthFailuresGoBackToTheApplication(t *testing.T) {
	tests := []struct {
		name          string
		providerError string
		exchangeError error
		expectedCode  string
	}{
		{name: "user cancelled at the provider", providerError: "access_denied", expectedCode: account.OAuthAccessDenied},
		{name: "provider exchange failed", exchangeError: errors.New("provider down"), expectedCode: account.OAuthServerError},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			fixture, provider := newFixtureWithOAuth(t)
			provider.err = test.exchangeError

			_, err := fixture.service.FinishOAuth(t.Context(), account.OAuthCallback{State: startOAuth(t, fixture), Code: "provider-code", Error: test.providerError})

			var oauthError *account.OAuthError
			require.ErrorAs(t, err, &oauthError)
			assert.Equal(t, test.expectedCode, oauthError.Code)
		})
	}
}

func TestAnOAuthStateWorksOnce(t *testing.T) {
	fixture, _ := newFixtureWithOAuth(t)
	state := startOAuth(t, fixture)
	_, err := fixture.service.FinishOAuth(t.Context(), account.OAuthCallback{State: state, Code: "provider-code"})
	require.NoError(t, err)

	_, err = fixture.service.FinishOAuth(t.Context(), account.OAuthCallback{State: state, Code: "provider-code"})

	require.ErrorIs(t, err, account.ErrInvalidOAuthState)
}

func TestAnOAuthStateExpiresAfterTenMinutes(t *testing.T) {
	fixture, _ := newFixtureWithOAuth(t)
	state := startOAuth(t, fixture)
	fixture.clock.Advance(10 * time.Minute)

	_, err := fixture.service.FinishOAuth(t.Context(), account.OAuthCallback{State: state, Code: "provider-code"})

	require.ErrorIs(t, err, account.ErrInvalidOAuthState)
}

func TestAnAuthorizationCodeNeedsTheRightVerifier(t *testing.T) {
	fixture, _ := newFixtureWithOAuth(t)
	authCode := finishOAuth(t, fixture)

	_, err := fixture.service.ExchangeAuthCode(t.Context(), authCode, "a-verifier-stolen-along-with-nothing-useful-at-all")

	require.ErrorIs(t, err, account.ErrInvalidAuthCode)
}

func TestAWrongVerifierSpendsTheAuthorizationCode(t *testing.T) {
	fixture, _ := newFixtureWithOAuth(t)
	authCode := finishOAuth(t, fixture)
	_, err := fixture.service.ExchangeAuthCode(t.Context(), authCode, "a-wrong-verifier-of-at-least-forty-three-characters")
	require.ErrorIs(t, err, account.ErrInvalidAuthCode)

	_, err = fixture.service.ExchangeAuthCode(t.Context(), authCode, testCodeVerifier)

	require.ErrorIs(t, err, account.ErrInvalidAuthCode)
}

func TestAnAuthorizationCodeExpiresAfterFiveMinutes(t *testing.T) {
	fixture, _ := newFixtureWithOAuth(t)
	authCode := finishOAuth(t, fixture)
	fixture.clock.Advance(5 * time.Minute)

	_, err := fixture.service.ExchangeAuthCode(t.Context(), authCode, testCodeVerifier)

	require.ErrorIs(t, err, account.ErrInvalidAuthCode)
}

func TestAuthorizeEndpointRedirectsToTheProvider(t *testing.T) {
	fixture, _ := newFixtureWithOAuth(t)
	client := newAPIClientFromFixture(t, fixture)

	recorder := client.send(http.MethodGet, "/authorize?provider=github&code_challenge="+testCodeChallenge+"&code_challenge_method=S256", "", "")

	assert.Equal(t, http.StatusFound, recorder.Code)
	assert.Contains(t, recorder.Header().Get("Location"), "https://provider.example.com/authorize?")
	assert.Equal(t, "no-referrer", recorder.Header().Get("Referrer-Policy"))
}

func TestAuthorizeEndpointShowsErrorsInsteadOfRedirecting(t *testing.T) {
	fixture, _ := newFixtureWithOAuth(t)
	client := newAPIClientFromFixture(t, fixture)

	recorder := client.send(http.MethodGet, "/authorize?provider=github&redirect_to=https://evil.example.net/&code_challenge="+testCodeChallenge+"&code_challenge_method=S256", "", "")

	assert.Equal(t, http.StatusBadRequest, recorder.Code)
	assert.Equal(t, "invalid_redirect", decode[errorBody](t, recorder).Error)
}

func TestCallbackEndpointRedirectsToTheApplicationWithACode(t *testing.T) {
	fixture, _ := newFixtureWithOAuth(t)
	client := newAPIClientFromFixture(t, fixture)

	recorder := client.send(http.MethodGet, "/callback?code=provider-code&state="+startOAuth(t, fixture), "", "")

	assert.Equal(t, http.StatusFound, recorder.Code)
	assert.Contains(t, recorder.Header().Get("Location"), "https://app.example.com/auth/callback?code=")
}

func TestCallbackEndpointAcceptsAFormPost(t *testing.T) {
	fixture, provider := newFixtureWithOAuth(t)
	client := newAPIClientFromFixture(t, fixture)
	form := url.Values{"code": {"provider-code"}, "state": {startOAuth(t, fixture)}, "user": {`{"name":{"firstName":"Bob","lastName":"Smith"}}`}}
	request := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/callback?state=ignored", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	recorder := httptest.NewRecorder()

	client.router.ServeHTTP(recorder, request)

	assert.Equal(t, http.StatusSeeOther, recorder.Code, recorder.Body.String())
	assert.Contains(t, recorder.Header().Get("Location"), "https://app.example.com/auth/callback?code=")
	assert.Equal(t, []string{`{"name":{"firstName":"Bob","lastName":"Smith"}}`}, provider.users)
}

func TestCallbackEndpointRefusesAnOversizedFormPost(t *testing.T) {
	fixture, _ := newFixtureWithOAuth(t)
	client := newAPIClientFromFixture(t, fixture)
	form := url.Values{"code": {"provider-code"}, "state": {startOAuth(t, fixture)}, "user": {strings.Repeat("x", 70<<10)}}
	request := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/callback", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	recorder := httptest.NewRecorder()

	client.router.ServeHTTP(recorder, request)

	assert.Equal(t, http.StatusBadRequest, recorder.Code)
}

func TestOAuthSignInKeepsTheProviderNameOfANewAccount(t *testing.T) {
	fixture, provider := newFixtureWithOAuth(t)
	provider.profile.Name = "Bob Smith"

	signedIn, err := fixture.service.ExchangeAuthCode(t.Context(), finishOAuth(t, fixture), testCodeVerifier)

	require.NoError(t, err)
	assert.JSONEq(t, `"Bob Smith"`, string(signedIn.User.UserMetadata["full_name"]))
}

func TestOAuthSignInLeavesTheMetadataOfAnExistingAccount(t *testing.T) {
	fixture, provider := newFixtureWithOAuth(t)
	_, err := fixture.signUp(t, bobEmail, "correct horse battery staple")
	require.NoError(t, err)
	provider.profile.Name = "Someone Else"

	signedIn, err := fixture.service.ExchangeAuthCode(t.Context(), finishOAuth(t, fixture), testCodeVerifier)

	require.NoError(t, err)
	assert.NotContains(t, signedIn.User.UserMetadata, "full_name")
}

func TestCallbackEndpointRejectsAnUnknownState(t *testing.T) {
	fixture, _ := newFixtureWithOAuth(t)
	client := newAPIClientFromFixture(t, fixture)

	recorder := client.send(http.MethodGet, "/callback?code=provider-code&state=never-issued", "", "")

	assert.Equal(t, http.StatusBadRequest, recorder.Code)
	assert.Equal(t, "invalid_state", decode[errorBody](t, recorder).Error)
}

func TestTokenEndpointExchangesAnAuthorizationCode(t *testing.T) {
	fixture, _ := newFixtureWithOAuth(t)
	client := newAPIClientFromFixture(t, fixture)
	authCode := finishOAuth(t, fixture)

	recorder := client.send(http.MethodPost, "/token?grant_type=pkce", `{"auth_code":"`+authCode+`","code_verifier":"`+testCodeVerifier+`"}`, "")

	require.Equal(t, http.StatusOK, recorder.Code, recorder.Body.String())
	assert.Equal(t, bobEmail, decode[sessionBody](t, recorder).User.Email)
}
