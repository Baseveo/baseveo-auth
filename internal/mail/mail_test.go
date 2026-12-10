package mail

import (
	"bytes"
	netmail "net/mail"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func newTestSender(t *testing.T) *SMTPSender {
	t.Helper()
	sender, err := netmail.ParseAddress("Baseveo <no-reply@example.com>")
	require.NoError(t, err)
	fixedTime := func() time.Time { return time.Date(2026, time.December, 6, 10, 0, 0, 0, time.UTC) }
	return NewSMTPSender(SMTPSettings{Host: "smtp.example.com", Port: "587", Sender: sender}, fixedTime, bytes.NewReader(make([]byte, 16)))
}

func TestComposeWritesTheHeadersAndAQuotedPrintableBody(t *testing.T) {
	sender := newTestSender(t)

	content, err := sender.compose(Message{To: "alice@example.com", Subject: "Confirm your email address", Body: "Open this link:\nhttps://app.example.com/?token=abc\n"})

	require.NoError(t, err)
	assert.Equal(t, "From: \"Baseveo\" <no-reply@example.com>\r\n"+
		"To: alice@example.com\r\n"+
		"Subject: Confirm your email address\r\n"+
		"Date: Sun, 06 Dec 2026 10:00:00 +0000\r\n"+
		"Message-ID: <00000000000000000000000000000000@example.com>\r\n"+
		"MIME-Version: 1.0\r\n"+
		"Content-Type: text/plain; charset=utf-8\r\n"+
		"Content-Transfer-Encoding: quoted-printable\r\n"+
		"\r\n"+
		"Open this link:\r\n"+
		"https://app.example.com/?token=3Dabc\r\n", string(content))
}

func TestComposeEncodesANonASCIISubject(t *testing.T) {
	sender := newTestSender(t)

	content, err := sender.compose(Message{To: "alice@example.com", Subject: "Réinitialisez", Body: "body"})

	require.NoError(t, err)
	assert.Contains(t, string(content), "Subject: =?utf-8?q?R=C3=A9initialisez?=\r\n")
}

func TestComposeRefusesLineBreaksInHeaders(t *testing.T) {
	tests := []struct {
		name    string
		message Message
	}{
		{name: "in the recipient", message: Message{To: "alice@example.com\r\nBcc: eve@example.com", Subject: "Hello"}},
		{name: "in the subject", message: Message{To: "alice@example.com", Subject: "Hello\nBcc: eve@example.com"}},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			sender := newTestSender(t)

			_, err := sender.compose(test.message)

			require.Error(t, err)
		})
	}
}

func TestComposeSendsTheTextAndTheHTMLAsAlternatives(t *testing.T) {
	sender := newTestSender(t)

	content, err := sender.compose(Message{
		To:      "alice@example.com",
		Subject: "Confirm your email address",
		Body:    "Open this link:\nhttps://app.example.com/?token=abc\n",
		HTML:    "<a href=\"https://app.example.com/?token=abc\">Confirm</a>\n",
	})

	require.NoError(t, err)
	assert.Equal(t, "From: \"Baseveo\" <no-reply@example.com>\r\n"+
		"To: alice@example.com\r\n"+
		"Subject: Confirm your email address\r\n"+
		"Date: Sun, 06 Dec 2026 10:00:00 +0000\r\n"+
		"Message-ID: <00000000000000000000000000000000@example.com>\r\n"+
		"MIME-Version: 1.0\r\n"+
		"Content-Type: multipart/alternative; boundary=\"=_00000000000000000000000000000000\"\r\n"+
		"\r\n"+
		"--=_00000000000000000000000000000000\r\n"+
		"Content-Transfer-Encoding: quoted-printable\r\n"+
		"Content-Type: text/plain; charset=utf-8\r\n"+
		"\r\n"+
		"Open this link:\r\n"+
		"https://app.example.com/?token=3Dabc\r\n"+
		"\r\n--=_00000000000000000000000000000000\r\n"+
		"Content-Transfer-Encoding: quoted-printable\r\n"+
		"Content-Type: text/html; charset=utf-8\r\n"+
		"\r\n"+
		"<a href=3D\"https://app.example.com/?token=3Dabc\">Confirm</a>\r\n"+
		"\r\n--=_00000000000000000000000000000000--\r\n", string(content))
}

func TestComposeKeepsWindowsLineEndingsSingle(t *testing.T) {
	sender := newTestSender(t)

	content, err := sender.compose(Message{To: "alice@example.com", Subject: "Hello", Body: "one\r\ntwo\n"})

	require.NoError(t, err)
	assert.Contains(t, string(content), "\r\n\r\none\r\ntwo\r\n")
}
