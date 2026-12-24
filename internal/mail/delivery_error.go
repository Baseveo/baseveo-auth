package mail

import (
	"errors"
	"fmt"
	"net/textproto"
)

// Result says what an attempt that failed means for the email.
type Result int

const (
	// ResultTransient means the server did not take the email and may take it later. Failures to
	// connect or authenticate are transient too: the operator can repair them.
	ResultTransient Result = iota
	// ResultPermanent means the server refused this email for good.
	ResultPermanent
	// ResultUncertain means the whole email was sent but the reply was lost. The server may have
	// taken it.
	ResultUncertain
)

// DeliveryError is why an attempt failed. Its text is safe to log and store: it never quotes the
// server's reply, which often repeats the recipient's address.
type DeliveryError struct {
	Result Result
	// Step is the part of the SMTP session that failed.
	Step string
	// Code is the server's reply code; 0 when it gave none.
	Code  int
	cause error
}

// Error gives a precise reason: starttls_not_offered, or the step and the reply code or cause.
func (failure *DeliveryError) Error() string {
	var malformed textproto.ProtocolError
	switch {
	case errors.Is(failure.cause, ErrSTARTTLSNotOffered):
		return ReasonSTARTTLSNotOffered
	case failure.Code != 0:
		return fmt.Sprintf("smtp_%s: reply %d", failure.Step, failure.Code)
	case errors.As(failure.cause, &malformed):
		return fmt.Sprintf("smtp_%s: malformed reply", failure.Step)
	default:
		return fmt.Sprintf("smtp_%s: %v", failure.Step, failure.cause)
	}
}

// Unwrap gives the cause, whose text can quote the server: match it, do not log it.
func (failure *DeliveryError) Unwrap() error { return failure.cause }

// newDeliveryError describes a failure that says nothing about the email itself.
func newDeliveryError(step string, cause error) *DeliveryError {
	failure := &DeliveryError{Step: step, cause: cause}
	var reply *textproto.Error
	if errors.As(cause, &reply) {
		failure.Code = reply.Code
	}
	return failure
}

// newMessageError describes a failure of a step about the email: a 5xx reply is then final
// (RFC 5321, section 4.2.1).
func newMessageError(step string, cause error) *DeliveryError {
	failure := newDeliveryError(step, cause)
	if failure.Code >= 500 {
		failure.Result = ResultPermanent
	}
	return failure
}
