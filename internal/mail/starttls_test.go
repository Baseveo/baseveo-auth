package mail

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	netmail "net/mail"
	"net/textproto"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// plaintextServer is an SMTP server on the loopback interface that never offers STARTTLS, as
// one whose answer was stripped on the way would look. It records the commands it receives.
type plaintextServer struct {
	listener net.Listener
	mutex    sync.Mutex
	commands []string
	done     sync.WaitGroup
	err      error
	// replies replaces the reply to a command; "." is the end of the email's content. An empty
	// reply hangs up instead.
	replies map[string]string
}

func startPlaintextServer(t *testing.T) *plaintextServer {
	t.Helper()
	return startScriptedServer(t, nil)
}

func startScriptedServer(t *testing.T, replies map[string]string) *plaintextServer {
	t.Helper()
	var listenConfig net.ListenConfig
	listener, err := listenConfig.Listen(t.Context(), "tcp", "127.0.0.1:0")
	require.NoError(t, err)
	server := &plaintextServer{listener: listener, replies: replies}
	server.done.Go(func() { server.err = server.serveOne() })
	t.Cleanup(func() {
		server.done.Wait()
		assert.NoError(t, server.err)
		assert.NoError(t, listener.Close())
	})
	return server
}

// serveOne answers one SMTP session with the replies a minimal server gives. A client that hangs
// up without QUIT ends the session normally.
func (server *plaintextServer) serveOne() (err error) {
	connection, err := server.listener.Accept()
	if err != nil {
		return fmt.Errorf("accept: %w", err)
	}
	defer func() { err = errors.Join(err, connection.Close()) }()
	reader := textproto.NewReader(bufio.NewReader(connection))
	writer := textproto.NewWriter(bufio.NewWriter(connection))
	if err := writer.PrintfLine("220 test ESMTP"); err != nil {
		return err
	}
	for {
		line, err := reader.ReadLine()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		command := strings.ToUpper(strings.SplitN(line, " ", 2)[0])
		server.mutex.Lock()
		server.commands = append(server.commands, command)
		server.mutex.Unlock()
		scripted, found := server.replies[command]
		if found && scripted == "" {
			return nil
		}
		if found {
			if err := writer.PrintfLine("%s", scripted); err != nil {
				return err
			}
			continue
		}
		switch command {
		case "EHLO":
			err = writer.PrintfLine("250-test\r\n250 8BITMIME")
		case "DATA":
			if err := writer.PrintfLine("354 go ahead"); err != nil {
				return err
			}
			if _, err := reader.ReadDotLines(); err != nil {
				return err
			}
			end, found := server.replies["."]
			switch {
			case found && end == "":
				return nil
			case found:
				err = writer.PrintfLine("%s", end)
			default:
				err = writer.PrintfLine("250 queued")
			}
		case "QUIT":
			return writer.PrintfLine("221 bye")
		default:
			err = writer.PrintfLine("250 ok")
		}
		if err != nil {
			return err
		}
	}
}

func (server *plaintextServer) received() []string {
	server.mutex.Lock()
	defer server.mutex.Unlock()
	return append([]string(nil), server.commands...)
}

func (server *plaintextServer) sender(t *testing.T, requireTLS bool) *SMTPSender {
	t.Helper()
	host, port, err := net.SplitHostPort(server.listener.Addr().String())
	require.NoError(t, err)
	from, err := netmail.ParseAddress("Baseveo <no-reply@example.com>")
	require.NoError(t, err)
	fixedTime := func() time.Time { return time.Date(2026, time.December, 12, 10, 0, 0, 0, time.UTC) }
	settings := SMTPSettings{Host: host, Port: port, Sender: from, RequireTLS: requireTLS}
	return NewSMTPSender(settings, fixedTime, bytes.NewReader(make([]byte, 16)))
}

var testMessage = Message{To: "alice@example.com", Subject: "Your sign-in link", Body: "123456"}

func TestSendingRefusesAServerThatDoesNotOfferSTARTTLS(t *testing.T) {
	server := startPlaintextServer(t)

	err := server.sender(t, true).Send(t.Context(), testMessage)

	require.ErrorIs(t, err, ErrSTARTTLSNotOffered)
	assert.NotContains(t, server.received(), "MAIL")
}

func TestSendingWithoutRequiredTLSGoesOnInClear(t *testing.T) {
	server := startPlaintextServer(t)

	err := server.sender(t, false).Send(t.Context(), testMessage)

	require.NoError(t, err)
	assert.Contains(t, server.received(), "DATA")
}

func TestAMissingSTARTTLSGivesItsReasonAndCanBeTriedAgain(t *testing.T) {
	server := startPlaintextServer(t)

	err := server.sender(t, true).Send(t.Context(), testMessage)

	var failure *DeliveryError
	require.ErrorAs(t, err, &failure)
	assert.Equal(t, ResultTransient, failure.Result)
	assert.Equal(t, "starttls_not_offered", failure.Error())
}

func TestOnlyLoopbackAddressesAndLocalhostCountAsLocalHosts(t *testing.T) {
	tests := []struct {
		host     string
		expected bool
	}{
		{host: "localhost", expected: true},
		{host: "LOCALHOST", expected: true},
		{host: "127.0.0.1", expected: true},
		{host: "127.8.9.10", expected: true},
		{host: "::1", expected: true},
		{host: "mailpit", expected: false},
		{host: "smtp.example.com", expected: false},
		{host: "10.0.0.5", expected: false},
		{host: "localhost.example.com", expected: false},
	}
	for _, test := range tests {
		t.Run(test.host, func(t *testing.T) {
			local := IsLocalHost(test.host)

			assert.Equal(t, test.expected, local)
		})
	}
}
