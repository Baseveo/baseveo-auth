package account_test

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/baseveo/baseveo-auth/internal/accesstoken"
	"github.com/baseveo/baseveo-auth/internal/account"
)

const (
	newAliceEmail = "alice@new.example.com"
	bobPassword   = "another long passphrase here"
)

// signedInAlice signs Alice up with email on and returns her session and token claims.
func signedInAlice(t *testing.T, fixture fixture) (account.SignedIn, accesstoken.Claims) {
	t.Helper()
	signedIn, err := fixture.signUp(t, aliceEmail, alicePassword)
	require.NoError(t, err)
	claims, err := fixture.accessTokens.Verify(signedIn.AccessToken)
	require.NoError(t, err)
	return signedIn, claims
}

func pointerTo[T any](value T) *T { return &value }

func TestUpdatingDataMergesItIntoTheUsersMetadata(t *testing.T) {
	fixture := newFixture(t)
	result, err := fixture.service.SignUp(t.Context(), aliceEmail, alicePassword, account.Metadata{"name": json.RawMessage(`"Alice"`), "lang": json.RawMessage(`"fr"`)}, "")
	require.NoError(t, err)
	claims, err := fixture.accessTokens.Verify(result.Session.AccessToken)
	require.NoError(t, err)

	updated, err := fixture.service.UpdateUser(t.Context(), account.Caller{UserID: claims.Subject, SessionID: claims.SessionID, AAL: claims.AAL}, account.UserUpdate{
		Data: account.Metadata{"lang": json.RawMessage(`null`), "theme": json.RawMessage(`"dark"`)},
	})

	require.NoError(t, err)
	assert.Equal(t, account.Metadata{"name": json.RawMessage(`"Alice"`), "theme": json.RawMessage(`"dark"`)}, updated.UserMetadata)
}

func TestARefusedFieldLeavesTheWholeUpdateUndone(t *testing.T) {
	fixture := newFixture(t)
	_, claims := signedInAlice(t, fixture)

	_, err := fixture.service.UpdateUser(t.Context(), account.Caller{UserID: claims.Subject, SessionID: claims.SessionID, AAL: claims.AAL}, account.UserUpdate{
		Password: pointerTo("short"), Data: account.Metadata{"name": json.RawMessage(`"Alice"`)},
	})

	require.ErrorIs(t, err, account.ErrWeakPassword)
	current, err := fixture.service.CurrentUser(t.Context(), claims.Subject)
	require.NoError(t, err)
	assert.Empty(t, current.UserMetadata)
}

func TestAnEmailChangeSendsALinkToTheNewAddressAndANoticeToTheCurrentOne(t *testing.T) {
	fixture := newFixtureWithEmail(t, emailOn)
	_, claims := signedInAlice(t, fixture)
	fixture.clock.Advance(2 * time.Minute)

	updated, err := fixture.service.UpdateUser(t.Context(), account.Caller{UserID: claims.Subject, SessionID: claims.SessionID, AAL: claims.AAL}, account.UserUpdate{Email: pointerTo("Alice@New.Example.com")})

	require.NoError(t, err)
	assert.Equal(t, aliceEmail, updated.Email)
	assert.Equal(t, newAliceEmail, updated.NewEmail)
	sent := fixture.mailer.messages()
	require.Len(t, sent, 3)
	assert.Equal(t, []string{newAliceEmail, aliceEmail}, []string{sent[1].To, sent[2].To})
	assert.Equal(t, "Your email address is about to change", sent[2].Subject)
}

func TestTheNewAddressConfirmsTheChangeWithTheLink(t *testing.T) {
	fixture := newFixtureWithEmail(t, emailOn)
	_, claims := signedInAlice(t, fixture)
	_, err := fixture.service.UpdateUser(t.Context(), account.Caller{UserID: claims.Subject, SessionID: claims.SessionID, AAL: claims.AAL}, account.UserUpdate{Email: pointerTo(newAliceEmail)})
	require.NoError(t, err)
	linkType, token := linkToken(t, fixture.mailer.messages()[1])

	signedIn, err := fixture.service.Verify(t.Context(), account.PurposeEmailChange, token)

	require.NoError(t, err)
	assert.Equal(t, "email_change", linkType)
	assert.Equal(t, newAliceEmail, signedIn.User.Email)
	assert.Empty(t, signedIn.User.NewEmail)
}

func TestTheNewAddressConfirmsTheChangeWithTheCodeAndTheCurrentAddress(t *testing.T) {
	fixture := newFixtureWithEmail(t, emailOn)
	_, claims := signedInAlice(t, fixture)
	_, err := fixture.service.UpdateUser(t.Context(), account.Caller{UserID: claims.Subject, SessionID: claims.SessionID, AAL: claims.AAL}, account.UserUpdate{Email: pointerTo(newAliceEmail)})
	require.NoError(t, err)
	code := emailCode(t, fixture.mailer.messages()[1])

	signedIn, err := fixture.service.VerifyCode(t.Context(), account.PurposeEmailChange, aliceEmail, code)

	require.NoError(t, err)
	assert.Equal(t, newAliceEmail, signedIn.User.Email)
}

func TestAnEmailChangeToATakenAddressFailsOnlyAtConfirmation(t *testing.T) {
	fixture := newFixtureWithEmail(t, emailOn)
	_, claims := signedInAlice(t, fixture)
	_, err := fixture.signUp(t, newAliceEmail, bobPassword)
	require.NoError(t, err)

	_, requestErr := fixture.service.UpdateUser(t.Context(), account.Caller{UserID: claims.Subject, SessionID: claims.SessionID, AAL: claims.AAL}, account.UserUpdate{Email: pointerTo(newAliceEmail)})
	_, token := linkToken(t, fixture.mailer.messages()[2])
	_, confirmErr := fixture.service.Verify(t.Context(), account.PurposeEmailChange, token)

	require.NoError(t, requestErr)
	require.ErrorIs(t, confirmErr, account.ErrEmailTaken)
}

func TestASecondEmailChangeWithinAMinuteIsRefused(t *testing.T) {
	fixture := newFixtureWithEmail(t, emailOn)
	_, claims := signedInAlice(t, fixture)
	_, err := fixture.service.UpdateUser(t.Context(), account.Caller{UserID: claims.Subject, SessionID: claims.SessionID, AAL: claims.AAL}, account.UserUpdate{Email: pointerTo(newAliceEmail)})
	require.NoError(t, err)

	_, err = fixture.service.UpdateUser(t.Context(), account.Caller{UserID: claims.Subject, SessionID: claims.SessionID, AAL: claims.AAL}, account.UserUpdate{Email: pointerTo("alice@other.example.com")})

	require.ErrorIs(t, err, account.ErrTooManyEmails)
}

func TestAnOlderEmailChangeLinkCannotConfirmANewerRequest(t *testing.T) {
	fixture := newFixtureWithEmail(t, emailOn)
	_, claims := signedInAlice(t, fixture)
	_, err := fixture.service.UpdateUser(t.Context(), account.Caller{UserID: claims.Subject, SessionID: claims.SessionID, AAL: claims.AAL}, account.UserUpdate{Email: pointerTo(newAliceEmail)})
	require.NoError(t, err)
	_, olderToken := linkToken(t, fixture.mailer.messages()[1])
	fixture.clock.Advance(2 * time.Minute)
	_, err = fixture.service.UpdateUser(t.Context(), account.Caller{UserID: claims.Subject, SessionID: claims.SessionID, AAL: claims.AAL}, account.UserUpdate{Email: pointerTo("alice@other.example.com")})
	require.NoError(t, err)

	_, err = fixture.service.Verify(t.Context(), account.PurposeEmailChange, olderToken)

	require.ErrorIs(t, err, account.ErrUnknownLink)
}

func TestChangingThePasswordCancelsAPendingEmailChange(t *testing.T) {
	fixture := newFixtureWithEmail(t, emailOn)
	_, claims := signedInAlice(t, fixture)
	_, err := fixture.service.UpdateUser(t.Context(), account.Caller{UserID: claims.Subject, SessionID: claims.SessionID, AAL: claims.AAL}, account.UserUpdate{Email: pointerTo(newAliceEmail)})
	require.NoError(t, err)
	_, token := linkToken(t, fixture.mailer.messages()[1])

	updated, changeErr := fixture.service.UpdateUser(t.Context(), account.Caller{UserID: claims.Subject, SessionID: claims.SessionID, AAL: claims.AAL}, account.UserUpdate{Password: pointerTo(bobPassword)})
	_, verifyErr := fixture.service.Verify(t.Context(), account.PurposeEmailChange, token)

	require.NoError(t, changeErr)
	assert.Empty(t, updated.NewEmail)
	require.ErrorIs(t, verifyErr, account.ErrUnknownLink)
}

func TestAnEmailChangeNeedsEmailSending(t *testing.T) {
	fixture := newFixture(t)
	_, claims := signedInAlice(t, fixture)

	_, err := fixture.service.UpdateUser(t.Context(), account.Caller{UserID: claims.Subject, SessionID: claims.SessionID, AAL: claims.AAL}, account.UserUpdate{Email: pointerTo(newAliceEmail)})

	require.ErrorIs(t, err, account.ErrEmailDisabled)
}

func TestSigningInRecordsTheTimeButRefreshingDoesNot(t *testing.T) {
	fixture := newFixture(t)
	_, err := fixture.signUp(t, aliceEmail, alicePassword)
	require.NoError(t, err)
	fixture.clock.Advance(time.Hour)
	signedIn, err := fixture.service.SignInWithPassword(t.Context(), aliceEmail, alicePassword)
	require.NoError(t, err)
	signInTime := fixture.clock.Now()
	fixture.clock.Advance(time.Minute)

	refreshed, err := fixture.service.Refresh(t.Context(), signedIn.RefreshToken)

	require.NoError(t, err)
	assert.Equal(t, signInTime, refreshed.User.LastSignInAt)
}

func TestSignOutScopesChooseWhichSessionsEnd(t *testing.T) {
	tests := []struct {
		name                 string
		scope                account.SignOutScope
		expectCurrentRevoked bool
		expectOtherRevoked   bool
	}{
		{name: "local", scope: account.SignOutLocal, expectCurrentRevoked: true, expectOtherRevoked: false},
		{name: "global", scope: account.SignOutGlobal, expectCurrentRevoked: true, expectOtherRevoked: true},
		{name: "others", scope: account.SignOutOthers, expectCurrentRevoked: false, expectOtherRevoked: true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			fixture := newFixture(t)
			current, claims := signedInAlice(t, fixture)
			other, err := fixture.service.SignInWithPassword(t.Context(), aliceEmail, alicePassword)
			require.NoError(t, err)

			err = fixture.service.SignOut(t.Context(), claims.Subject, claims.SessionID, test.scope)

			require.NoError(t, err)
			_, currentErr := fixture.service.Refresh(t.Context(), current.RefreshToken)
			_, otherErr := fixture.service.Refresh(t.Context(), other.RefreshToken)
			assert.Equal(t, test.expectCurrentRevoked, currentErr != nil)
			assert.Equal(t, test.expectOtherRevoked, otherErr != nil)
		})
	}
}

func TestSettingsListTheWaysToSignIn(t *testing.T) {
	fixture := newFixtureWith(t, emailConfirmationRequired, func(dependencies *account.Dependencies) {
		dependencies.OAuthProviders = map[string]account.OAuthProvider{"github": nil}
	})

	settings := fixture.service.Settings()

	assert.Equal(t, account.Settings{Providers: []string{"email", "github"}, EmailEnabled: true, EmailConfirmationRequired: true, PasswordMinLength: 15}, settings)
}
