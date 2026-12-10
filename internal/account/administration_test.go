package account_test

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/baseveo/baseveo-auth/internal/account"
)

func TestAppMetadataSetByTheAdministratorReachesTheNextToken(t *testing.T) {
	fixture := newFixture(t)
	signedIn, _ := signedInAlice(t, fixture)

	_, err := fixture.service.UpdateUserAsAdmin(t.Context(), signedIn.User.ID, account.AdminUpdate{
		AppMetadata: account.Metadata{"plan": json.RawMessage(`"pro"`)},
	})
	require.NoError(t, err)
	refreshed, err := fixture.service.Refresh(t.Context(), signedIn.RefreshToken)

	require.NoError(t, err)
	claims, err := fixture.accessTokens.Verify(refreshed.AccessToken)
	require.NoError(t, err)
	assert.JSONEq(t, `{"plan":"pro","provider":"email","providers":["email"]}`, marshal(t, claims.AppMetadata))
}

func TestTheProviderKeysOfAppMetadataAreTheServicesOwn(t *testing.T) {
	fixture := newFixture(t)
	signedIn, _ := signedInAlice(t, fixture)

	_, err := fixture.service.UpdateUserAsAdmin(t.Context(), signedIn.User.ID, account.AdminUpdate{
		AppMetadata: account.Metadata{"providers": json.RawMessage(`[]`)},
	})

	var metadataError *account.MetadataError
	require.ErrorAs(t, err, &metadataError)
	assert.Equal(t, "reserved_metadata_key", metadataError.Reason)
}

func TestABannedUserCannotSignInEvenWithTheRightPassword(t *testing.T) {
	fixture := newFixture(t)
	signedIn, _ := signedInAlice(t, fixture)

	_, banErr := fixture.service.UpdateUserAsAdmin(t.Context(), signedIn.User.ID, account.AdminUpdate{Ban: pointerTo(24 * time.Hour)})
	_, rightPasswordErr := fixture.service.SignInWithPassword(t.Context(), aliceEmail, alicePassword)
	_, wrongPasswordErr := fixture.service.SignInWithPassword(t.Context(), aliceEmail, "not the password at all")
	_, refreshErr := fixture.service.Refresh(t.Context(), signedIn.RefreshToken)

	require.NoError(t, banErr)
	require.ErrorIs(t, rightPasswordErr, account.ErrUserBanned)
	require.ErrorIs(t, wrongPasswordErr, account.ErrInvalidCredentials)
	require.ErrorIs(t, refreshErr, account.ErrSessionRevoked)
}

func TestABanEndsAtItsTime(t *testing.T) {
	fixture := newFixture(t)
	signedIn, _ := signedInAlice(t, fixture)
	_, err := fixture.service.UpdateUserAsAdmin(t.Context(), signedIn.User.ID, account.AdminUpdate{Ban: pointerTo(time.Hour)})
	require.NoError(t, err)
	fixture.clock.Advance(time.Hour)

	_, err = fixture.service.SignInWithPassword(t.Context(), aliceEmail, alicePassword)

	require.NoError(t, err)
}

func TestABanOfZeroLiftsTheBan(t *testing.T) {
	fixture := newFixture(t)
	signedIn, _ := signedInAlice(t, fixture)
	_, err := fixture.service.UpdateUserAsAdmin(t.Context(), signedIn.User.ID, account.AdminUpdate{Ban: pointerTo(24 * time.Hour)})
	require.NoError(t, err)

	lifted, err := fixture.service.UpdateUserAsAdmin(t.Context(), signedIn.User.ID, account.AdminUpdate{Ban: pointerTo(time.Duration(0))})

	require.NoError(t, err)
	assert.True(t, lifted.BannedUntil.IsZero())
}

func TestAnAdministratorChangesTheEmailAtOnceAndVouchesForIt(t *testing.T) {
	fixture := newFixtureWithEmail(t, emailOn)
	signedIn, _ := signedInAlice(t, fixture)

	updated, err := fixture.service.UpdateUserAsAdmin(t.Context(), signedIn.User.ID, account.AdminUpdate{Email: pointerTo(newAliceEmail)})

	require.NoError(t, err)
	assert.Equal(t, newAliceEmail, updated.Email)
	assert.Equal(t, fixture.clock.Now(), updated.EmailConfirmedAt)
}

func TestAnAdministratorCannotGiveAUserAnAddressInUse(t *testing.T) {
	fixture := newFixture(t)
	signedIn, _ := signedInAlice(t, fixture)
	_, err := fixture.signUp(t, newAliceEmail, bobPassword)
	require.NoError(t, err)

	_, err = fixture.service.UpdateUserAsAdmin(t.Context(), signedIn.User.ID, account.AdminUpdate{Email: pointerTo(newAliceEmail)})

	require.ErrorIs(t, err, account.ErrEmailTaken)
}

func TestANewPasswordSetByTheAdministratorEndsEverySession(t *testing.T) {
	fixture := newFixture(t)
	signedIn, _ := signedInAlice(t, fixture)

	_, err := fixture.service.UpdateUserAsAdmin(t.Context(), signedIn.User.ID, account.AdminUpdate{Password: pointerTo(bobPassword)})

	require.NoError(t, err)
	_, refreshErr := fixture.service.Refresh(t.Context(), signedIn.RefreshToken)
	require.ErrorIs(t, refreshErr, account.ErrSessionRevoked)
}

func TestASoftDeletionFreesTheAddressAndKeepsTheRow(t *testing.T) {
	fixture := newFixture(t)
	signedIn, _ := signedInAlice(t, fixture)

	deleteErr := fixture.service.DeleteUser(t.Context(), signedIn.User.ID, true)
	kept, getErr := fixture.service.GetUser(t.Context(), signedIn.User.ID)
	_, signUpAgainErr := fixture.signUp(t, aliceEmail, alicePassword)

	require.NoError(t, deleteErr)
	require.NoError(t, getErr)
	assert.Equal(t, signedIn.User.ID+"@deleted.invalid", kept.Email)
	assert.Equal(t, fixture.clock.Now(), kept.DeletedAt)
	assert.Empty(t, kept.AppMetadata)
	require.NoError(t, signUpAgainErr)
}

func TestASoftlyDeletedUserIsGoneForThemselvesAndTheUserList(t *testing.T) {
	fixture := newFixture(t)
	signedIn, claims := signedInAlice(t, fixture)

	require.NoError(t, fixture.service.DeleteUser(t.Context(), signedIn.User.ID, true))

	_, currentErr := fixture.service.CurrentUser(t.Context(), claims.Subject)
	_, refreshErr := fixture.service.Refresh(t.Context(), signedIn.RefreshToken)
	page, listErr := fixture.service.ListUsers(t.Context(), account.UserQuery{Limit: 10})
	require.ErrorIs(t, currentErr, account.ErrUserNotFound)
	require.ErrorIs(t, refreshErr, account.ErrSessionRevoked)
	require.NoError(t, listErr)
	assert.Empty(t, page.Users)
}

func TestAGeneratedLinkWorksWithoutAnyEmailSent(t *testing.T) {
	fixture := newFixtureWithEmail(t, emailOn)
	signedIn, _ := signedInAlice(t, fixture)
	sentBefore := len(fixture.mailer.messages())

	link, err := fixture.service.GenerateLink(t.Context(), account.LinkRequest{Type: "magiclink", Email: aliceEmail})
	require.NoError(t, err)
	verified, verifyErr := fixture.service.VerifyCode(t.Context(), account.PurposeMagicLink, aliceEmail, link.Code)

	assert.Equal(t, signedIn.User.ID, link.User.ID)
	assert.Contains(t, link.Link, "type=magiclink")
	require.NoError(t, verifyErr)
	assert.Equal(t, signedIn.User.ID, verified.User.ID)
	assert.Len(t, fixture.mailer.messages(), sentBefore)
}

func TestAGeneratedSignupLinkCreatesTheUser(t *testing.T) {
	fixture := newFixtureWithEmail(t, emailOn)

	link, err := fixture.service.GenerateLink(t.Context(), account.LinkRequest{
		Type: "signup", Email: aliceEmail, Password: alicePassword, Data: account.Metadata{"name": json.RawMessage(`"Alice"`)},
	})

	require.NoError(t, err)
	assert.Equal(t, aliceEmail, link.User.Email)
	assert.Equal(t, account.Metadata{"name": json.RawMessage(`"Alice"`)}, link.User.UserMetadata)
	assert.True(t, link.User.EmailConfirmedAt.IsZero())
}

func TestGeneratedLinksRefuseWhatTheyCannotServe(t *testing.T) {
	tests := []struct {
		name     string
		mode     emailMode
		request  account.LinkRequest
		expected error
	}{
		{name: "unknown user", mode: emailOn, request: account.LinkRequest{Type: "recovery", Email: aliceEmail}, expected: account.ErrUserNotFound},
		{name: "unknown type", mode: emailOn, request: account.LinkRequest{Type: "reset", Email: aliceEmail}, expected: account.ErrInvalidLinkType},
		{name: "no SITE_URL", mode: emailOff, request: account.LinkRequest{Type: "magiclink", Email: aliceEmail}, expected: account.ErrLinksDisabled},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			fixture := newFixtureWithEmail(t, test.mode)

			_, err := fixture.service.GenerateLink(t.Context(), test.request)

			require.ErrorIs(t, err, test.expected)
		})
	}
}

func TestAGeneratedEmailChangeLinkMovesTheAccount(t *testing.T) {
	fixture := newFixtureWithEmail(t, emailOn)
	signedInAlice(t, fixture)

	link, err := fixture.service.GenerateLink(t.Context(), account.LinkRequest{Type: "email_change", Email: aliceEmail, NewEmail: newAliceEmail})
	require.NoError(t, err)
	verified, verifyErr := fixture.service.VerifyCode(t.Context(), account.PurposeEmailChange, aliceEmail, link.Code)

	assert.Equal(t, newAliceEmail, link.User.NewEmail)
	require.NoError(t, verifyErr)
	assert.Equal(t, newAliceEmail, verified.User.Email)
}

func TestAnInvitationLetsTheUserInAndConfirmsTheAddress(t *testing.T) {
	fixture := newFixtureWithEmail(t, emailOn)

	invited, err := fixture.service.Invite(t.Context(), bobEmail, account.Metadata{"team": json.RawMessage(`"ops"`)}, "")
	require.NoError(t, err)
	linkType, token := linkToken(t, fixture.mailer.messages()[0])
	signedIn, verifyErr := fixture.service.Verify(t.Context(), account.PurposeInvite, token)

	assert.Equal(t, "invite", linkType)
	require.NoError(t, verifyErr)
	assert.Equal(t, invited.ID, signedIn.User.ID)
	assert.False(t, signedIn.User.EmailConfirmedAt.IsZero())
	assert.Equal(t, account.Metadata{"team": json.RawMessage(`"ops"`)}, signedIn.User.UserMetadata)
}

func TestInvitingARegisteredAddressIsRefused(t *testing.T) {
	fixture := newFixtureWithEmail(t, emailOn)
	signedInAlice(t, fixture)

	_, err := fixture.service.Invite(t.Context(), aliceEmail, nil, "")

	require.ErrorIs(t, err, account.ErrEmailTaken)
}
