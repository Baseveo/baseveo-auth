package mail

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestAFailureTellsWhetherTheEmailIsWorthAnotherAttempt(t *testing.T) {
	tests := []struct {
		name     string
		replies  map[string]string
		expected Result
		reason   string
	}{
		{name: "mailbox busy", replies: map[string]string{"RCPT": "450 4.2.1 alice@example.com is busy"}, expected: ResultTransient, reason: "smtp_recipient: reply 450"},
		{name: "unknown mailbox", replies: map[string]string{"RCPT": "550 5.1.1 alice@example.com unknown"}, expected: ResultPermanent, reason: "smtp_recipient: reply 550"},
		{name: "sender refused", replies: map[string]string{"MAIL": "553 no"}, expected: ResultPermanent, reason: "smtp_sender: reply 553"},
		{name: "content refused", replies: map[string]string{".": "554 5.7.1 spam for alice@example.com"}, expected: ResultPermanent, reason: "smtp_acceptance: reply 554"},
		{name: "content refused for now", replies: map[string]string{".": "451 greylisted"}, expected: ResultTransient, reason: "smtp_acceptance: reply 451"},
		{name: "lost reply to the content", replies: map[string]string{".": ""}, expected: ResultUncertain, reason: "smtp_acceptance: EOF"},
		{name: "malformed reply to the content", replies: map[string]string{".": "alice@example.com"}, expected: ResultUncertain, reason: "smtp_acceptance: malformed reply"},
		{name: "hang-up before the content", replies: map[string]string{"DATA": ""}, expected: ResultTransient, reason: "smtp_data: EOF"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			server := startScriptedServer(t, test.replies)

			err := server.sender(t, false).Send(t.Context(), testMessage)

			var failure *DeliveryError
			require.ErrorAs(t, err, &failure)
			assert.Equal(t, test.expected, failure.Result)
			assert.Equal(t, test.reason, err.Error())
		})
	}
}

func TestAnAcceptedEmailIsSentEvenWhenTheGoodbyeFails(t *testing.T) {
	server := startScriptedServer(t, map[string]string{"QUIT": ""})

	err := server.sender(t, false).Send(t.Context(), testMessage)

	require.NoError(t, err)
}

func TestCancellingInterruptsAServerThatDoesNotAnswer(t *testing.T) {
	// The reply never completes the line of a multi-line reply: the client keeps waiting.
	server := startScriptedServer(t, map[string]string{"MAIL": "250-wait"})
	ctx, cancel := context.WithCancel(t.Context())
	time.AfterFunc(50*time.Millisecond, cancel)

	started := time.Now()
	err := server.sender(t, false).Send(ctx, testMessage)

	var failure *DeliveryError
	require.ErrorAs(t, err, &failure)
	assert.Equal(t, ResultTransient, failure.Result)
	assert.Less(t, time.Since(started), 5*time.Second)
}

func TestARefusedConnectionCanBeTriedAgain(t *testing.T) {
	sender := newTestSender(t)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()

	err := sender.Send(ctx, testMessage)

	var failure *DeliveryError
	require.ErrorAs(t, err, &failure)
	assert.Equal(t, ResultTransient, failure.Result)
	assert.ErrorIs(t, err, context.Canceled)
}

func TestTheMessageIDComesFromTheMessage(t *testing.T) {
	message := testMessage
	message.ID = "0123abcd"

	content, err := newTestSender(t).compose(message)

	require.NoError(t, err)
	assert.Contains(t, string(content), "Message-ID: <0123abcd@example.com>\r\n")
}
