package account_test

import (
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/baseveo/baseveo-auth/internal/account"
	"github.com/baseveo/baseveo-auth/internal/mail"
)

// newFixtureWithRedirects has email on, and the additional redirect URLs of the OAuth tests
// without OAuth: email links use the allow list on their own.
func newFixtureWithRedirects(t *testing.T, mode emailMode) fixture {
	t.Helper()
	return newFixtureWith(t, mode, func(dependencies *account.Dependencies) {
		for _, address := range []string{localDevelopmentSite, mobileAppCallback} {
			allowed, err := url.Parse(address)
			require.NoError(t, err)
			dependencies.AdditionalRedirectURLs = append(dependencies.AdditionalRedirectURLs, allowed)
		}
	})
}

// emailLink returns the link of an email the service sent: the line after the first blank line.
func emailLink(t *testing.T, message mail.Message) *url.URL {
	t.Helper()
	_, rest, found := strings.Cut(message.Body, "\n\n")
	require.True(t, found, message.Body)
	line, _, _ := strings.Cut(rest, "\n")
	link, err := url.Parse(line)
	require.NoError(t, err)
	return link
}

// withoutQuery is link's address without its query, which carries the token.
func withoutQuery(link *url.URL) string {
	stripped := *link
	stripped.RawQuery = ""
	return stripped.String()
}

func TestEmailLinksOpenAnAllowedRedirect(t *testing.T) {
	tests := []struct {
		name       string
		linkType   string
		redirectTo string
		send       func(t *testing.T, fixture fixture, redirectTo string)
	}{
		{
			name: "sign-up", linkType: "signup", redirectTo: "http://localhost:3000/welcome",
			send: func(t *testing.T, fixture fixture, redirectTo string) {
				_, err := fixture.service.SignUp(t.Context(), aliceEmail, alicePassword, nil, redirectTo)
				require.NoError(t, err)
			},
		},
		{
			name: "resent confirmation", linkType: "signup", redirectTo: "https://app.example.com/confirmed",
			send: func(t *testing.T, fixture fixture, redirectTo string) {
				_, err := fixture.service.SignUp(t.Context(), aliceEmail, alicePassword, nil, "")
				require.NoError(t, err)
				fixture.clock.Advance(2 * time.Minute)
				require.NoError(t, fixture.service.ResendConfirmation(t.Context(), aliceEmail, redirectTo))
			},
		},
		{
			name: "password recovery", linkType: "recovery", redirectTo: "https://app.example.com/reset-password",
			send: func(t *testing.T, fixture fixture, redirectTo string) {
				_, err := fixture.service.SignUp(t.Context(), aliceEmail, alicePassword, nil, "")
				require.NoError(t, err)
				require.NoError(t, fixture.service.RequestPasswordRecovery(t.Context(), aliceEmail, redirectTo))
			},
		},
		{
			name: "magic link", linkType: "magiclink", redirectTo: "http://localhost:3000/",
			send: func(t *testing.T, fixture fixture, redirectTo string) {
				require.NoError(t, fixture.service.RequestMagicLink(t.Context(), bobEmail, true, nil, redirectTo))
			},
		},
		{
			name: "email change", linkType: "email_change", redirectTo: "https://app.example.com/settings?tab=account",
			send: func(t *testing.T, fixture fixture, redirectTo string) {
				_, claims := signedInAlice(t, fixture)
				_, err := fixture.service.UpdateUser(t.Context(), account.Caller{UserID: claims.Subject, SessionID: claims.SessionID, AAL: claims.AAL}, account.UserUpdate{
					Email: pointerTo("alice@new.example.com"), RedirectTo: redirectTo,
				})
				require.NoError(t, err)
			},
		},
		{
			name: "invitation", linkType: "invite", redirectTo: "https://app.example.com/join",
			send: func(t *testing.T, fixture fixture, redirectTo string) {
				_, err := fixture.service.Invite(t.Context(), bobEmail, nil, redirectTo)
				require.NoError(t, err)
			},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			fixture := newFixtureWithRedirects(t, emailOn)

			test.send(t, fixture, test.redirectTo)

			messages := fixture.mailer.messages()
			require.NotEmpty(t, messages)
			var linkEmail mail.Message
			for _, message := range messages {
				if strings.Contains(message.Body, "code: ") {
					linkEmail = message
				}
			}
			link := emailLink(t, linkEmail)
			expected, err := url.Parse(test.redirectTo)
			require.NoError(t, err)
			assert.Equal(t, withoutQuery(expected), withoutQuery(link))
			for name, values := range expected.Query() {
				assert.Equal(t, values, link.Query()[name], "the page keeps its own query parameter %s", name)
			}
			assert.Equal(t, test.linkType, link.Query().Get("type"))
			assert.NotEmpty(t, link.Query().Get("token"))
		})
	}
}

func TestEmailLinksOpenTheSiteWithoutRedirect(t *testing.T) {
	fixture := newFixtureWithRedirects(t, emailOn)

	require.NoError(t, fixture.service.RequestMagicLink(t.Context(), bobEmail, true, nil, ""))

	messages := fixture.mailer.messages()
	require.Len(t, messages, 1)
	link := emailLink(t, messages[0])
	assert.Equal(t, "https://app.example.com/auth/callback", withoutQuery(link))
	assert.Equal(t, "fr", link.Query().Get("lang"))
}

func TestARedirectedLinkTokenStillSignsIn(t *testing.T) {
	fixture := newFixtureWithRedirects(t, emailOn)
	require.NoError(t, fixture.service.RequestMagicLink(t.Context(), bobEmail, true, nil, "http://localhost:3000/"))
	link := emailLink(t, fixture.mailer.messages()[0])

	signedIn, err := fixture.service.Verify(t.Context(), account.PurposeMagicLink, link.Query().Get("token"))

	require.NoError(t, err)
	assert.Equal(t, bobEmail, signedIn.User.Email)
}

func TestEmailLinksRefuseRedirectsOutsideTheAllowList(t *testing.T) {
	tests := []struct {
		name       string
		redirectTo string
		expected   error
	}{
		{name: "another site", redirectTo: "https://evil.example/", expected: account.ErrRedirectNotAllowed},
		{name: "a subdomain of the site", redirectTo: "https://evil.app.example.com/", expected: account.ErrRedirectNotAllowed},
		{name: "the site over http", redirectTo: "http://app.example.com/auth/callback", expected: account.ErrRedirectNotAllowed},
		{name: "another port", redirectTo: "http://localhost:3001/", expected: account.ErrRedirectNotAllowed},
		{name: "credentials", redirectTo: "https://evil.example@app.example.com/", expected: account.ErrRedirectNotAllowed},
		{name: "relative address", redirectTo: "/auth/callback", expected: account.ErrRedirectNotAllowed},
		{name: "protocol-relative address", redirectTo: "//evil.example/", expected: account.ErrRedirectNotAllowed},
		{name: "javascript", redirectTo: "javascript:alert(1)", expected: account.ErrRedirectNotAllowed},
		{name: "allowed application address", redirectTo: "myapp://auth/callback", expected: account.ErrEmailRedirectNotWeb},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			fixture := newFixtureWithRedirects(t, emailOn)
			_, err := fixture.service.SignUp(t.Context(), aliceEmail, alicePassword, nil, "")
			require.NoError(t, err)
			bob, err := fixture.signUp(t, bobEmail, alicePassword)
			require.NoError(t, err)
			claims, err := fixture.accessTokens.Verify(bob.AccessToken)
			require.NoError(t, err)
			fixture.clock.Advance(2 * time.Minute)
			sentBefore := len(fixture.mailer.messages())

			errs := map[string]error{}
			_, errs["sign-up"] = fixture.service.SignUp(t.Context(), "carol@example.com", alicePassword, nil, test.redirectTo)
			errs["resend"] = fixture.service.ResendConfirmation(t.Context(), aliceEmail, test.redirectTo)
			errs["recovery"] = fixture.service.RequestPasswordRecovery(t.Context(), aliceEmail, test.redirectTo)
			errs["magic link"] = fixture.service.RequestMagicLink(t.Context(), aliceEmail, true, nil, test.redirectTo)
			_, errs["email change"] = fixture.service.UpdateUser(t.Context(), account.Caller{UserID: claims.Subject, SessionID: claims.SessionID, AAL: claims.AAL}, account.UserUpdate{
				Email: pointerTo("bob@new.example.com"), RedirectTo: test.redirectTo,
			})
			_, errs["invitation"] = fixture.service.Invite(t.Context(), "dave@example.com", nil, test.redirectTo)
			_, errs["generated link"] = fixture.service.GenerateLink(t.Context(), account.LinkRequest{Type: "magiclink", Email: aliceEmail, RedirectTo: test.redirectTo})

			for request, err := range errs {
				require.ErrorIs(t, err, test.expected, request)
			}
			assert.Len(t, fixture.mailer.messages(), sentBefore, "no email goes out")
			_, err = fixture.service.SignInWithPassword(t.Context(), "carol@example.com", alicePassword)
			assert.ErrorIs(t, err, account.ErrInvalidCredentials, "no account is created")
		})
	}
}

func TestARefusedRedirectDoesNotRevealWhetherTheAccountExists(t *testing.T) {
	fixture := newFixtureWithRedirects(t, emailOn)
	_, err := fixture.service.SignUp(t.Context(), aliceEmail, alicePassword, nil, "")
	require.NoError(t, err)

	forKnownAccount := fixture.service.RequestPasswordRecovery(t.Context(), aliceEmail, "https://evil.example/")
	forUnknownAccount := fixture.service.RequestPasswordRecovery(t.Context(), "nobody@example.com", "https://evil.example/")

	assert.Equal(t, forKnownAccount, forUnknownAccount)
}

func TestGeneratedLinksOpenAnAllowedRedirect(t *testing.T) {
	fixture := newFixtureWithRedirects(t, emailOn)
	_, err := fixture.service.SignUp(t.Context(), aliceEmail, alicePassword, nil, "")
	require.NoError(t, err)

	link, err := fixture.service.GenerateLink(t.Context(), account.LinkRequest{Type: "recovery", Email: aliceEmail, RedirectTo: "http://localhost:3000/reset"})

	require.NoError(t, err)
	parsed, err := url.Parse(link.Link)
	require.NoError(t, err)
	assert.Equal(t, "http://localhost:3000/reset", withoutQuery(parsed))
	assert.Equal(t, "recovery", parsed.Query().Get("type"))
}

func TestEmailEndpointsTakeRedirectTo(t *testing.T) {
	tests := []struct {
		name   string
		target string
		body   string
		status int
	}{
		{name: "sign-up", target: "/signup", body: `{"email":"carol@example.com","password":"correct horse battery staple","redirect_to":"http://localhost:3000/welcome"}`, status: http.StatusCreated},
		{name: "resend", target: "/resend", body: `{"email":"alice@example.com","redirect_to":"http://localhost:3000/welcome"}`, status: http.StatusAccepted},
		{name: "recovery", target: "/recover", body: `{"email":"alice@example.com","redirect_to":"http://localhost:3000/reset"}`, status: http.StatusAccepted},
		{name: "magic link", target: "/otp", body: `{"email":"alice@example.com","redirect_to":"http://localhost:3000/"}`, status: http.StatusAccepted},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			fixture := newFixtureWithRedirects(t, emailOn)
			client := newAPIClientFromFixture(t, fixture)
			client.send(http.MethodPost, "/signup", aliceCredentials, "")
			fixture.clock.Advance(2 * time.Minute)
			sentBefore := len(fixture.mailer.messages())

			recorder := client.send(http.MethodPost, test.target, test.body, "")

			require.Equal(t, test.status, recorder.Code, recorder.Body.String())
			messages := fixture.mailer.messages()
			require.Len(t, messages, sentBefore+1)
			assert.Equal(t, "localhost:3000", emailLink(t, messages[len(messages)-1]).Host)
		})
	}
}

func TestEmailEndpointsRefuseADisallowedRedirectTo(t *testing.T) {
	tests := []struct {
		name           string
		role           string
		method         string
		target         string
		body           string
		expectedReason string
	}{
		{name: "sign-up", method: http.MethodPost, target: "/signup", body: `{"email":"carol@example.com","password":"correct horse battery staple","redirect_to":"https://evil.example/"}`},
		{name: "resend", method: http.MethodPost, target: "/resend", body: `{"email":"alice@example.com","redirect_to":"https://evil.example/"}`},
		{name: "recovery", method: http.MethodPost, target: "/recover", body: `{"email":"nobody@example.com","redirect_to":"https://evil.example/"}`},
		{name: "magic link", method: http.MethodPost, target: "/otp", body: `{"email":"alice@example.com","redirect_to":"myapp://auth/callback"}`, expectedReason: "redirect_not_web"},
		{name: "invitation", role: "service_role", method: http.MethodPost, target: "/invite", body: `{"email":"dave@example.com","redirect_to":"https://evil.example/"}`},
		{name: "generated link", role: "service_role", method: http.MethodPost, target: "/admin/generate_link", body: `{"type":"magiclink","email":"alice@example.com","redirect_to":"https://evil.example/"}`},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			client := newAPIClientFromFixture(t, newFixtureWithRedirects(t, emailOn))
			client.send(http.MethodPost, "/signup", aliceCredentials, "")

			recorder := client.sendAs(test.role, test.method, test.target, test.body)

			require.Equal(t, http.StatusBadRequest, recorder.Code, recorder.Body.String())
			body := decode[detailedError](t, recorder)
			assert.Equal(t, "invalid_redirect", body.Error)
			assert.Equal(t, "redirect_to", body.Parameter)
			assert.Equal(t, test.expectedReason, body.Reason)
		})
	}
}

func TestUpdateUserEndpointRefusesADisallowedRedirectTo(t *testing.T) {
	fixture := newFixtureWithRedirects(t, emailOn)
	client := newAPIClientFromFixture(t, fixture)
	session := decode[sessionBody](t, client.send(http.MethodPost, "/signup", aliceCredentials, ""))

	recorder := client.send(http.MethodPut, "/user", `{"email":"alice@new.example.com","redirect_to":"https://evil.example/"}`, session.AccessToken)

	require.Equal(t, http.StatusBadRequest, recorder.Code, recorder.Body.String())
	assert.Equal(t, "invalid_redirect", decode[errorBody](t, recorder).Error)
	user := client.send(http.MethodGet, "/user", "", session.AccessToken)
	assert.Contains(t, user.Body.String(), `"new_email":null`, "the email change was not started")
}
