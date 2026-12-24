package account_test

import (
	"encoding/hex"
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/baseveo/baseveo-auth/internal/account"
	"github.com/baseveo/baseveo-auth/internal/mailqueue"
)

func TestAFullQueueAnswersTheSameForEveryAddress(t *testing.T) {
	requests := []struct {
		path string
		body func(email string) string
	}{
		{path: "/signup", body: func(email string) string { return `{"email":"` + email + `","password":"` + alicePassword + `"}` }},
		{path: "/recover", body: func(email string) string { return `{"email":"` + email + `"}` }},
		{path: "/resend", body: func(email string) string { return `{"email":"` + email + `"}` }},
		{path: "/otp", body: func(email string) string { return `{"email":"` + email + `"}` }},
	}
	for _, request := range requests {
		t.Run(request.path, func(t *testing.T) {
			fixture := newFixtureWithEmail(t, emailConfirmationRequired)
			_, err := fixture.service.SignUp(t.Context(), aliceEmail, alicePassword, nil, "")
			require.NoError(t, err)
			fixture.mailer.setFull(true)
			client := newAPIClientFromFixture(t, fixture)

			known := client.send(http.MethodPost, request.path, request.body(aliceEmail), "")
			unknown := client.send(http.MethodPost, request.path, request.body("bob@example.com"), "")

			assert.Equal(t, http.StatusServiceUnavailable, known.Code)
			assert.Equal(t, "60", known.Header().Get("Retry-After"))
			assert.Equal(t, "email_queue_full", decode[errorBody](t, known).Error)
			assert.Equal(t, known.Code, unknown.Code)
			assert.Equal(t, known.Body.String(), unknown.Body.String())
			_, err = fixture.store.FindUserByEmail(t.Context(), "bob@example.com")
			assert.ErrorIs(t, err, account.ErrUserNotFound)
		})
	}
}

func TestAFullQueueKeepsTheEarlierLinkUsable(t *testing.T) {
	fixture := newFixtureWithEmail(t, emailConfirmationRequired)
	_, err := fixture.service.SignUp(t.Context(), aliceEmail, alicePassword, nil, "")
	require.NoError(t, err)
	fixture.clock.Advance(2 * time.Minute)
	fixture.mailer.setFull(true)

	err = fixture.service.ResendConfirmation(t.Context(), aliceEmail, "")

	require.ErrorIs(t, err, mailqueue.ErrFull)
	_, token := linkToken(t, fixture.mailer.messages()[0])
	_, err = fixture.service.Verify(t.Context(), account.PurposeEmailConfirmation, token)
	assert.NoError(t, err)
}

func TestSignUpWithoutMandatoryConfirmationGoesOnWhenTheQueueIsFull(t *testing.T) {
	fixture := newFixtureWithEmail(t, emailOn)
	fixture.mailer.setFull(true)

	_, err := fixture.signUp(t, aliceEmail, alicePassword)

	require.NoError(t, err)
	assert.Empty(t, fixture.mailer.messages())
}

func TestAnEmailIsTiedToItsLinkAndExpiresWithIt(t *testing.T) {
	fixture := newFixtureWithEmail(t, emailOn)
	_, err := fixture.signUp(t, aliceEmail, alicePassword)
	require.NoError(t, err)

	require.NoError(t, fixture.service.RequestPasswordRecovery(t.Context(), aliceEmail, ""))

	email := fixture.mailer.lastEmail(t)
	assert.Equal(t, "recovery", email.Kind)
	assert.NotEmpty(t, email.UserID)
	assert.Equal(t, fixture.clock.Now().Add(time.Hour), email.ExpiresAt)
	assert.Contains(t, fixture.store.oneTimeTokens, hex.EncodeToString(email.TokenHash))
}
