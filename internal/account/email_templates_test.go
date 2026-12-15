package account_test

import (
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/baseveo/baseveo-auth/internal/account"
	"github.com/baseveo/baseveo-auth/internal/emailtemplate"
)

// customTemplates replace every subject and text, and give the sign-up email an HTML version.
var customTemplates = fstest.MapFS{
	"confirmation.subject.txt":         {Data: []byte("Bienvenue {{.Email}}\n")},
	"confirmation.txt":                 {Data: []byte("Confirmez : {{.Link}} (code {{.Code}}), depuis {{.SiteURL}}\n")},
	"confirmation.html":                {Data: []byte(`<a href="{{.Link}}">Confirmer</a> {{.Code}}`)},
	"recovery.subject.txt":             {Data: []byte("Mot de passe oublié\n")},
	"recovery.txt":                     {Data: []byte("Réinitialisez : {{.Link}} (code {{.Code}})\n")},
	"magic_link.subject.txt":           {Data: []byte("Votre lien de connexion\n")},
	"magic_link.txt":                   {Data: []byte("Connectez-vous : {{.Link}} (code {{.Code}})\n")},
	"email_change.subject.txt":         {Data: []byte("Confirmez {{.NewEmail}}\n")},
	"email_change.txt":                 {Data: []byte("{{.Email}} devient {{.NewEmail}} : {{.Link}} (code {{.Code}})\n")},
	"email_change_notice.subject.txt":  {Data: []byte("Changement d'adresse\n")},
	"email_change_current.subject.txt": {Data: []byte("Confirmez le changement\n")},
	"email_change_current.txt":         {Data: []byte("{{.Email}} confirme {{.NewEmail}} : {{.Link}} (code {{.Code}})\n")},
	"email_change_notice.txt":          {Data: []byte("{{.Email}} va devenir {{.NewEmail}}.\n")},
	"invite.subject.txt":               {Data: []byte("Vous êtes invité\n")},
	"invite.txt":                       {Data: []byte("Acceptez : {{.Link}} (code {{.Code}})\n")},
}

func newFixtureWithCustomTemplates(t *testing.T) fixture {
	t.Helper()
	templates, err := emailtemplate.Load(customTemplates)
	require.NoError(t, err)
	return newFixtureWith(t, emailOn, func(dependencies *account.Dependencies) {
		dependencies.EmailTemplates = templates
	})
}

func TestTheConfirmationEmailUsesTheCustomTemplates(t *testing.T) {
	fixture := newFixtureWithCustomTemplates(t)

	_, err := fixture.service.SignUp(t.Context(), aliceEmail, alicePassword, nil, "")

	require.NoError(t, err)
	messages := fixture.mailer.messages()
	require.Len(t, messages, 1)
	assert.Equal(t, aliceEmail, messages[0].To)
	assert.Equal(t, "Bienvenue "+aliceEmail, messages[0].Subject)
	assert.Contains(t, messages[0].Body, "depuis "+testSiteURL+"\n")
	linkType, token := linkToken(t, messages[0])
	assert.Equal(t, "signup", linkType)
	_, err = fixture.service.Verify(t.Context(), account.PurposeEmailConfirmation, token)
	require.NoError(t, err)
	assert.Contains(t, messages[0].HTML, `<a href="https://app.example.com/auth/callback?lang=fr&amp;token=`)
	assert.Contains(t, messages[0].HTML, "&amp;type=signup\">Confirmer</a>")
}

func TestEachEmailUsesTheTemplateOfItsKind(t *testing.T) {
	fixture := newFixtureWithCustomTemplates(t)
	_, claims := signedInAlice(t, fixture)
	fixture.clock.Advance(2 * time.Minute)

	require.NoError(t, fixture.service.RequestPasswordRecovery(t.Context(), aliceEmail, ""))
	require.NoError(t, fixture.service.RequestMagicLink(t.Context(), aliceEmail, false, nil, ""))
	_, err := fixture.service.Invite(t.Context(), "bob@example.com", nil, "")
	require.NoError(t, err)
	_, err = fixture.service.UpdateUser(t.Context(), account.NewCaller(claims), account.UserUpdate{Email: pointerTo(newAliceEmail), CurrentPassword: alicePassword})
	require.NoError(t, err)

	messages := fixture.mailer.messages()
	require.Len(t, messages, 6)
	subjects := make([]string, len(messages))
	for index, message := range messages {
		subjects[index] = message.Subject
	}
	assert.Equal(t, []string{
		"Bienvenue " + aliceEmail, "Mot de passe oublié", "Votre lien de connexion", "Vous êtes invité",
		"Confirmez " + newAliceEmail, "Confirmez le changement",
	}, subjects)
	assert.Equal(t, newAliceEmail, messages[4].To)
	assert.Contains(t, messages[4].Body, aliceEmail+" devient "+newAliceEmail+" : https://")
	assert.Equal(t, aliceEmail, messages[5].To)
	assert.Contains(t, messages[5].Body, aliceEmail+" confirme "+newAliceEmail+" : https://")
	for _, message := range messages[1:6] {
		assert.Empty(t, message.HTML, message.Subject)
		assert.Len(t, emailCodeIn(t, message.Body), 6, message.Subject)
	}
}

// emailCodeIn returns the code that the custom templates write as "(code 123456)".
func emailCodeIn(t *testing.T, body string) string {
	t.Helper()
	const marker = "(code "
	start := strings.Index(body, marker)
	require.GreaterOrEqual(t, start, 0, body)
	return body[start+len(marker) : start+len(marker)+6]
}
