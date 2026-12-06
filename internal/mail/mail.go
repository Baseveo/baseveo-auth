// Package mail sends plain-text emails over SMTP, in the background so that a slow mail server
// neither delays responses nor reveals through timing whether an account exists.
package mail

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"mime"
	"mime/quotedprintable"
	"net"
	netmail "net/mail"
	"net/smtp"
	"strings"
	"sync"
	"time"
)

// implicitTLSPort is the SMTP submission port where TLS starts with the connection (RFC 8314).
const implicitTLSPort = "465"

// Message is one plain-text email to one recipient.
type Message struct {
	To      string
	Subject string
	Body    string
}

// SMTPSettings say how to reach the mail server and who emails come from.
type SMTPSettings struct {
	Host     string
	Port     string
	Username string
	Password string
	// Sender is the From address, with or without a display name: "Baseveo <no-reply@example.com>".
	Sender *netmail.Address
}

// SMTPSender delivers messages to an SMTP server, one connection per message.
type SMTPSender struct {
	settings SMTPSettings
	// now and random are time.Now and crypto/rand.Reader in production; they date and identify messages.
	now    func() time.Time
	random io.Reader
}

// NewSMTPSender returns a sender for these settings.
func NewSMTPSender(settings SMTPSettings, now func() time.Time, random io.Reader) *SMTPSender {
	return &SMTPSender{settings: settings, now: now, random: random}
}

// Send delivers the message, giving up when ctx ends.
func (sender *SMTPSender) Send(ctx context.Context, message Message) error {
	content, err := sender.compose(message)
	if err != nil {
		return err
	}

	connection, err := sender.dial(ctx)
	if err != nil {
		return err
	}
	if deadline, found := ctx.Deadline(); found {
		if err := connection.SetDeadline(deadline); err != nil {
			return errors.Join(fmt.Errorf("set SMTP deadline: %w", err), connection.Close())
		}
	}

	client, err := smtp.NewClient(connection, sender.settings.Host)
	if err != nil {
		return errors.Join(fmt.Errorf("start SMTP session: %w", err), connection.Close())
	}
	if err := sender.deliver(client, message.To, content); err != nil {
		return errors.Join(err, client.Close())
	}
	if err := client.Quit(); err != nil {
		return fmt.Errorf("end SMTP session: %w", err)
	}
	return nil
}

func (sender *SMTPSender) dial(ctx context.Context) (net.Conn, error) {
	address := net.JoinHostPort(sender.settings.Host, sender.settings.Port)
	var dialer net.Dialer
	if sender.settings.Port == implicitTLSPort {
		tlsDialer := tls.Dialer{NetDialer: &dialer, Config: sender.tlsConfig()}
		connection, err := tlsDialer.DialContext(ctx, "tcp", address)
		if err != nil {
			return nil, fmt.Errorf("connect to SMTP server with TLS: %w", err)
		}
		return connection, nil
	}
	connection, err := dialer.DialContext(ctx, "tcp", address)
	if err != nil {
		return nil, fmt.Errorf("connect to SMTP server: %w", err)
	}
	return connection, nil
}

func (sender *SMTPSender) deliver(client *smtp.Client, recipient string, content []byte) error {
	if sender.settings.Port != implicitTLSPort {
		if offered, _ := client.Extension("STARTTLS"); offered {
			if err := client.StartTLS(sender.tlsConfig()); err != nil {
				return fmt.Errorf("start TLS: %w", err)
			}
		}
	}
	if sender.settings.Username != "" {
		// PlainAuth refuses to send the password over an unencrypted connection, except to localhost.
		auth := smtp.PlainAuth("", sender.settings.Username, sender.settings.Password, sender.settings.Host)
		if err := client.Auth(auth); err != nil {
			return fmt.Errorf("authenticate to SMTP server: %w", err)
		}
	}
	if err := client.Mail(sender.settings.Sender.Address); err != nil {
		return fmt.Errorf("set SMTP sender: %w", err)
	}
	if err := client.Rcpt(recipient); err != nil {
		return fmt.Errorf("set SMTP recipient: %w", err)
	}
	writer, err := client.Data()
	if err != nil {
		return fmt.Errorf("start SMTP data: %w", err)
	}
	if _, err := writer.Write(content); err != nil {
		return errors.Join(fmt.Errorf("write SMTP data: %w", err), writer.Close())
	}
	if err := writer.Close(); err != nil {
		return fmt.Errorf("finish SMTP data: %w", err)
	}
	return nil
}

// tlsConfig requires TLS 1.3 (decision 0015). CurvePreferences stays empty on purpose: Go's
// default already prefers the hybrid post-quantum key exchanges, and listing groups would only
// remove some of them.
func (sender *SMTPSender) tlsConfig() *tls.Config {
	return &tls.Config{ServerName: sender.settings.Host, MinVersion: tls.VersionTLS13}
}

// compose builds the RFC 5322 message: headers, then the body in quoted-printable UTF-8.
func (sender *SMTPSender) compose(message Message) ([]byte, error) {
	// A line break in a header value would let it add headers of its own.
	if strings.ContainsAny(message.To+message.Subject, "\r\n") {
		return nil, errors.New("recipient and subject must fit on one line")
	}

	identifier := make([]byte, 16)
	if _, err := io.ReadFull(sender.random, identifier); err != nil {
		return nil, fmt.Errorf("generate message ID: %w", err)
	}
	senderAddress := sender.settings.Sender.Address
	domain := senderAddress[strings.LastIndex(senderAddress, "@")+1:]

	var content bytes.Buffer
	headers := []string{
		"From: " + sender.settings.Sender.String(),
		"To: " + message.To,
		"Subject: " + mime.QEncoding.Encode("utf-8", message.Subject),
		"Date: " + sender.now().Format(time.RFC1123Z),
		"Message-ID: <" + hex.EncodeToString(identifier) + "@" + domain + ">",
		"MIME-Version: 1.0",
		"Content-Type: text/plain; charset=utf-8",
		"Content-Transfer-Encoding: quoted-printable",
	}
	content.WriteString(strings.Join(headers, "\r\n"))
	content.WriteString("\r\n\r\n")

	body := quotedprintable.NewWriter(&content)
	if _, err := body.Write([]byte(strings.ReplaceAll(message.Body, "\n", "\r\n"))); err != nil {
		return nil, fmt.Errorf("encode body: %w", err)
	}
	if err := body.Close(); err != nil {
		return nil, fmt.Errorf("encode body: %w", err)
	}
	return content.Bytes(), nil
}

// Sender is what Background hands messages to.
type Sender interface {
	Send(ctx context.Context, message Message) error
}

// Background sends messages on their own goroutine and logs the ones that fail.
type Background struct {
	next    Sender
	timeout time.Duration
	pending sync.WaitGroup
}

// NewBackground wraps next; each message gets timeout to be delivered.
func NewBackground(next Sender, timeout time.Duration) *Background {
	return &Background{next: next, timeout: timeout}
}

// Send returns at once. The caller's cancellation does not stop delivery, since the response
// that triggered the email is usually already sent.
func (background *Background) Send(ctx context.Context, message Message) error {
	detached := context.WithoutCancel(ctx)
	background.pending.Go(func() {
		sendContext, cancel := context.WithTimeout(detached, background.timeout)
		defer cancel()
		if err := background.next.Send(sendContext, message); err != nil {
			slog.ErrorContext(sendContext, "email not sent", "subject", message.Subject, "error", err)
		}
	})
	return nil
}

// Wait blocks until every message handed over so far is sent or has failed.
func (background *Background) Wait() {
	background.pending.Wait()
}
