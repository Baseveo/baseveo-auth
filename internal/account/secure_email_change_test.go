package account_test

import (
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/baseveo/baseveo-auth/internal/accesstoken"
	"github.com/baseveo/baseveo-auth/internal/account"
	"github.com/baseveo/baseveo-auth/internal/mail"
)

// requestSecureEmailChange signs Alice up and asks to move her account to newAliceEmail, which
// sends a link to each address. It returns her token's claims, the email to the new address,
// then the one to the current address.
func requestSecureEmailChange(t *testing.T, fixture fixture) (accesstoken.Claims, mail.Message, mail.Message) {
	t.Helper()
	_, claims := signedInAlice(t, fixture)
	fixture.clock.Advance(2 * time.Minute)
	_, err := fixture.service.UpdateUser(t.Context(), account.NewCaller(claims), account.UserUpdate{
		Email: pointerTo(newAliceEmail), CurrentPassword: alicePassword,
	})
	require.NoError(t, err)
	sent := fixture.mailer.messages()
	require.Len(t, sent, 3)
	return claims, sent[1], sent[2]
}

// confirmWithLink uses the link of an email of an email change.
func confirmWithLink(t *testing.T, fixture fixture, message mail.Message) (account.SignedIn, error) {
	t.Helper()
	_, token := linkToken(t, message)
	return fixture.service.Verify(t.Context(), account.PurposeEmailChange, token)
}

func TestASecureEmailChangeSendsALinkToEachAddress(t *testing.T) {
	fixture := newFixtureWithEmail(t, emailOn)

	_, toNew, toCurrent := requestSecureEmailChange(t, fixture)

	assert.Equal(t, newAliceEmail, toNew.To)
	assert.Equal(t, "Confirm your new email address", toNew.Subject)
	assert.Equal(t, aliceEmail, toCurrent.To)
	assert.Equal(t, "Confirm the change of your email address", toCurrent.Subject)
	assert.Contains(t, toCurrent.Body, "change its email address to "+newAliceEmail+".")
}

func TestTheFirstConfirmationOfASecureEmailChangeKeepsTheAddress(t *testing.T) {
	tests := []struct {
		name  string
		first func(toNew, toCurrent mail.Message) mail.Message
	}{
		{name: "new address first", first: func(toNew, _ mail.Message) mail.Message { return toNew }},
		{name: "current address first", first: func(_, toCurrent mail.Message) mail.Message { return toCurrent }},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			fixture := newFixtureWithEmail(t, emailOn)
			claims, toNew, toCurrent := requestSecureEmailChange(t, fixture)

			_, err := confirmWithLink(t, fixture, test.first(toNew, toCurrent))

			require.ErrorIs(t, err, account.ErrOtherAddressMustConfirm)
			user, err := fixture.service.GetUser(t.Context(), claims.Subject)
			require.NoError(t, err)
			assert.Equal(t, aliceEmail, user.Email)
			assert.Equal(t, newAliceEmail, user.NewEmail)
		})
	}
}

func TestBothConfirmationsApplyASecureEmailChangeInEitherOrder(t *testing.T) {
	tests := []struct {
		name          string
		first, second func(toNew, toCurrent mail.Message) mail.Message
	}{
		{
			name:   "new address first",
			first:  func(toNew, _ mail.Message) mail.Message { return toNew },
			second: func(_, toCurrent mail.Message) mail.Message { return toCurrent },
		},
		{
			name:   "current address first",
			first:  func(_, toCurrent mail.Message) mail.Message { return toCurrent },
			second: func(toNew, _ mail.Message) mail.Message { return toNew },
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			fixture := newFixtureWithEmail(t, emailOn)
			_, toNew, toCurrent := requestSecureEmailChange(t, fixture)
			_, err := confirmWithLink(t, fixture, test.first(toNew, toCurrent))
			require.ErrorIs(t, err, account.ErrOtherAddressMustConfirm)

			signedIn, err := confirmWithLink(t, fixture, test.second(toNew, toCurrent))

			require.NoError(t, err)
			assert.Equal(t, newAliceEmail, signedIn.User.Email)
			assert.Empty(t, signedIn.User.NewEmail)
			assert.NotEmpty(t, signedIn.AccessToken)
		})
	}
}

func TestASecureEmailChangeAlsoConfirmsWithTheTwoCodes(t *testing.T) {
	fixture := newFixtureWithEmail(t, emailOn)
	_, toNew, toCurrent := requestSecureEmailChange(t, fixture)
	_, err := fixture.service.VerifyCode(t.Context(), account.PurposeEmailChange, aliceEmail, emailCode(t, toCurrent))
	require.ErrorIs(t, err, account.ErrOtherAddressMustConfirm)

	signedIn, err := fixture.service.VerifyCode(t.Context(), account.PurposeEmailChange, aliceEmail, emailCode(t, toNew))

	require.NoError(t, err)
	assert.Equal(t, newAliceEmail, signedIn.User.Email)
}

func TestANewEmailChangeRequestDiscardsAnEarlierConfirmation(t *testing.T) {
	fixture := newFixtureWithEmail(t, emailOn)
	claims, _, toCurrent := requestSecureEmailChange(t, fixture)
	_, err := confirmWithLink(t, fixture, toCurrent)
	require.ErrorIs(t, err, account.ErrOtherAddressMustConfirm)
	fixture.clock.Advance(2 * time.Minute)
	_, err = fixture.service.UpdateUser(t.Context(), account.NewCaller(claims), account.UserUpdate{
		Email: pointerTo("alice@other.example.com"), CurrentPassword: alicePassword,
	})
	require.NoError(t, err)
	sent := fixture.mailer.messages()

	_, err = confirmWithLink(t, fixture, sent[len(sent)-2])

	require.ErrorIs(t, err, account.ErrOtherAddressMustConfirm)
}

func TestTheFirstConfirmationAnswersWithAMessageAndNoSession(t *testing.T) {
	client := newAPIClientWithEmail(t, emailOn)
	session := client.signUp()
	change := client.send(http.MethodPut, "/user", `{"email":"alice@new.example.com",`+currentPasswordJSON+`}`, session.AccessToken)
	require.Equal(t, http.StatusOK, change.Code, change.Body.String())
	sent := client.fixture.mailer.messages()
	linkType, token := linkToken(t, sent[len(sent)-1])

	recorder := client.send(http.MethodPost, "/verify", `{"type":"`+linkType+`","token":"`+token+`"}`, "")

	assert.Equal(t, http.StatusOK, recorder.Code)
	assert.JSONEq(t, `{"message":"confirmed: the address changes once the link or code sent to the other address is used too"}`, recorder.Body.String())
}
