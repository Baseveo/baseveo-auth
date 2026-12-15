package emailtemplate_test

import (
	"testing"
	"testing/fstest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/baseveo/baseveo-auth/internal/emailtemplate"
)

var linkData = emailtemplate.Data{
	Email:   "alice@example.com",
	Link:    "https://app.example.com/?token=abc&type=signup",
	Code:    "042195",
	SiteURL: "https://app.example.com/",
}

func file(content string) *fstest.MapFile {
	return &fstest.MapFile{Data: []byte(content)}
}

func TestTheBuiltInTemplatesShowTheLinkAndTheCode(t *testing.T) {
	set := emailtemplate.Default()

	for _, kind := range emailtemplate.Kinds {
		if kind == emailtemplate.EmailChangeNotice || kind == emailtemplate.Reauthentication {
			continue
		}
		t.Run(string(kind), func(t *testing.T) {
			email, err := set.Render(kind, linkData)

			require.NoError(t, err)
			assert.NotEmpty(t, email.Subject)
			assert.NotContains(t, email.Subject, "\n")
			assert.Contains(t, email.Text, "\n\n"+linkData.Link+"\n\n")
			assert.Contains(t, email.Text, "Or enter this code: "+linkData.Code+"\n")
			assert.Empty(t, email.HTML)
		})
	}
}

func TestTheBuiltInNoticeNamesTheNewAddress(t *testing.T) {
	email, err := emailtemplate.Default().Render(emailtemplate.EmailChangeNotice, emailtemplate.Data{Email: "alice@example.com", NewEmail: "eve@example.com"})

	require.NoError(t, err)
	assert.Equal(t, "Your email address is about to change", email.Subject)
	assert.Contains(t, email.Text, "change its email address to eve@example.com.")
}

func TestTheBuiltInCurrentAddressConfirmationNamesTheNewAddress(t *testing.T) {
	data := linkData
	data.NewEmail = "alice@example.org"

	email, err := emailtemplate.Default().Render(emailtemplate.EmailChangeCurrent, data)

	require.NoError(t, err)
	assert.Equal(t, "Confirm the change of your email address", email.Subject)
	assert.Contains(t, email.Text, "change its email address to alice@example.org.")
}

func TestTheBuiltInReauthenticationEmailShowsOnlyTheCode(t *testing.T) {
	email, err := emailtemplate.Default().Render(emailtemplate.Reauthentication, emailtemplate.Data{Email: "alice@example.com", Code: "042195"})

	require.NoError(t, err)
	assert.Equal(t, "Your reauthentication code", email.Subject)
	assert.Contains(t, email.Text, "enter this code: 042195\n")
	assert.NotContains(t, email.Text, "https://")
}

func TestLoadedFilesReplaceTheBuiltInOnesFileByFile(t *testing.T) {
	directory := fstest.MapFS{
		"confirmation.subject.txt": file("Confirmez votre adresse {{.Email}}\n"),
		"recovery.txt":             file("Nouveau mot de passe : {{.Link}}\nCode : {{.Code}}\n"),
	}

	set, err := emailtemplate.Load(directory)

	require.NoError(t, err)
	confirmation, err := set.Render(emailtemplate.Confirmation, linkData)
	require.NoError(t, err)
	assert.Equal(t, "Confirmez votre adresse alice@example.com", confirmation.Subject)
	assert.Contains(t, confirmation.Text, "To confirm your email address")
	recovery, err := set.Render(emailtemplate.Recovery, linkData)
	require.NoError(t, err)
	assert.Equal(t, "Reset your password", recovery.Subject)
	assert.Equal(t, "Nouveau mot de passe : "+linkData.Link+"\nCode : 042195\n", recovery.Text)
}

func TestTheHTMLVersionEscapesTheValuesItShows(t *testing.T) {
	directory := fstest.MapFS{
		"invite.txt":  file("{{.Link}}\n"),
		"invite.html": file(`<p>Welcome {{.Email}}</p><a href="{{.Link}}">Accept</a><p>{{.Code}}</p>`),
	}
	set, err := emailtemplate.Load(directory)
	require.NoError(t, err)

	email, err := set.Render(emailtemplate.Invite, emailtemplate.Data{Email: "<b>alice</b>@example.com", Link: "https://app.example.com/?token=abc&type=invite", Code: "123456"})

	require.NoError(t, err)
	assert.Equal(t, `<p>Welcome &lt;b&gt;alice&lt;/b&gt;@example.com</p><a href="https://app.example.com/?token=abc&amp;type=invite">Accept</a><p>123456</p>`, email.HTML)
	assert.Equal(t, "https://app.example.com/?token=abc&type=invite\n", email.Text)
}

func TestLoadIgnoresHiddenFiles(t *testing.T) {
	directory := fstest.MapFS{
		".gitkeep":       file(""),
		"..data/invalid": file("{{"),
	}

	_, err := emailtemplate.Load(directory)

	require.NoError(t, err)
}

func TestLoadRefusesTemplatesThatCannotBeUsed(t *testing.T) {
	tests := []struct {
		name            string
		directory       fstest.MapFS
		expectedProblem string
	}{
		{
			name:            "misspelt file name",
			directory:       fstest.MapFS{"confirm.txt": file("{{.Link}}")},
			expectedProblem: "confirm.txt is not an email template: expected <kind>.subject.txt, <kind>.txt or <kind>.html, where <kind> is one of confirmation, recovery, magic_link, email_change, invite, email_change_notice",
		},
		{
			name:            "syntax error",
			directory:       fstest.MapFS{"recovery.txt": file("{{.Link}")},
			expectedProblem: "recovery.txt",
		},
		{
			name:            "unknown value",
			directory:       fstest.MapFS{"magic_link.txt": file("{{.Link}} {{.Token}}")},
			expectedProblem: "can't evaluate field Token",
		},
		{
			name:            "unknown value in HTML",
			directory:       fstest.MapFS{"magic_link.txt": file("{{.Link}}"), "magic_link.html": file("{{.ConfirmationURL}}")},
			expectedProblem: "can't evaluate field ConfirmationURL",
		},
		{
			name:            "neither link nor code",
			directory:       fstest.MapFS{"invite.txt": file("You are invited.\n")},
			expectedProblem: "invite.txt shows neither {{.Link}} nor {{.Code}}",
		},
		{
			name:            "empty subject",
			directory:       fstest.MapFS{"recovery.subject.txt": file("\n")},
			expectedProblem: "recovery.subject.txt gives an empty subject",
		},
		{
			name:            "subject on several lines",
			directory:       fstest.MapFS{"recovery.subject.txt": file("Reset\nyour password\n")},
			expectedProblem: "recovery.subject.txt gives a subject on several lines",
		},
		{
			name:            "HTML without text",
			directory:       fstest.MapFS{"confirmation.html": file(`<a href="{{.Link}}">Confirm</a>`)},
			expectedProblem: "confirmation.html needs confirmation.txt too",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			_, err := emailtemplate.Load(test.directory)

			require.Error(t, err)
			assert.Contains(t, err.Error(), test.expectedProblem)
		})
	}
}

func TestLoadReportsEveryProblemAtOnce(t *testing.T) {
	directory := fstest.MapFS{
		"signup.txt":           file("{{.Link}}"),
		"recovery.subject.txt": file(""),
		"invite.txt":           file("{{.Link"),
	}

	_, err := emailtemplate.Load(directory)

	require.Error(t, err)
	assert.Contains(t, err.Error(), "signup.txt is not an email template")
	assert.Contains(t, err.Error(), "recovery.subject.txt gives an empty subject")
	assert.Contains(t, err.Error(), "invite.txt")
}
