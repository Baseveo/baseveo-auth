package account

import (
	"errors"
	"math"
	"net/http"
	"strconv"
	"time"

	"github.com/baseveo/baseveo-auth/internal/accesstoken"
	"github.com/baseveo/baseveo-go/httperror"
	"github.com/baseveo/baseveo-go/suggest"
)

// factorTypes are the factor types POST /factors accepts.
var factorTypes = []string{FactorTypeTOTP}

type factorResponse struct {
	ID           string    `json:"id"`
	FriendlyName string    `json:"friendly_name"`
	FactorType   string    `json:"factor_type"`
	Status       string    `json:"status"`
	CreatedAt    time.Time `json:"created_at"`
	UpdatedAt    time.Time `json:"updated_at"`
}

type enrolRequest struct {
	FactorType   string `json:"factor_type"`
	FriendlyName string `json:"friendly_name"`
	Issuer       string `json:"issuer"`
}

type totpEnrolment struct {
	Secret string `json:"secret"`
	URI    string `json:"uri"`
	QRCode string `json:"qr_code"`
}

type enrolmentResponse struct {
	ID           string        `json:"id"`
	FactorType   string        `json:"factor_type"`
	FriendlyName string        `json:"friendly_name"`
	TOTP         totpEnrolment `json:"totp"`
}

type challengeResponse struct {
	ID        string `json:"id"`
	ExpiresAt int64  `json:"expires_at"`
}

type verifyFactorRequest struct {
	ChallengeID string `json:"challenge_id"`
	Code        string `json:"code"`
}

// registerFactors mounts the second factor routes of the signed-in user.
func (handler *Handler) registerFactors(router *http.ServeMux) {
	router.HandleFunc("POST /factors", handler.enrol)
	router.HandleFunc("POST /factors/{id}/challenge", handler.challenge)
	router.HandleFunc("POST /factors/{id}/verify", handler.verifyFactor)
	router.HandleFunc("DELETE /factors/{id}", handler.unenrol)
	router.HandleFunc("POST /recovery-codes", handler.generateRecoveryCodes)
	router.HandleFunc("GET /recovery-codes", handler.describeRecoveryCodes)
	router.HandleFunc("POST /recovery-codes/verify", handler.verifyRecoveryCode)
}

func newFactorResponse(factor Factor) factorResponse {
	return factorResponse{
		ID: factor.ID, FriendlyName: factor.FriendlyName, FactorType: factor.Type, Status: factor.Status,
		CreatedAt: factor.CreatedAt.UTC(), UpdatedAt: factor.UpdatedAt.UTC(),
	}
}

// callerOf describes the signed-in user of a verified access token.
func callerOf(claims accesstoken.Claims) Caller {
	return Caller{UserID: claims.Subject, SessionID: claims.SessionID, AAL: claims.AAL}
}

func writeInsufficientAAL(writer http.ResponseWriter) {
	writeError(writer, http.StatusForbidden, "insufficient_aal", ErrInsufficientAAL.Error())
}

// writeFactorError answers the refusals shared by the factor routes. It reports false when err
// is none of them.
func writeFactorError(writer http.ResponseWriter, err error) bool {
	switch {
	case errors.Is(err, ErrMFADisabled):
		writeError(writer, http.StatusServiceUnavailable, "mfa_disabled", ErrMFADisabled.Error())
	case errors.Is(err, ErrInsufficientAAL):
		writeInsufficientAAL(writer)
	case errors.Is(err, ErrAnonymousUser):
		writeError(writer, http.StatusForbidden, "anonymous_user", "an anonymous user cannot enrol a second factor")
	case errors.Is(err, ErrFactorNotFound):
		writeError(writer, http.StatusNotFound, "factor_not_found", ErrFactorNotFound.Error())
	case errors.Is(err, ErrUserNotFound):
		writeUnauthorized(writer, "user_not_found")
	case errors.Is(err, ErrSessionNotFound):
		writeUnauthorized(writer, "session_revoked")
	case errors.Is(err, ErrTooManyFactorAttempts):
		writeTooManyFactorAttempts(writer, err)
	default:
		return false
	}
	return true
}

// writeTooManyFactorAttempts answers a code refused by the per-user limit of wrong codes. Only
// the holder of a session of this user can see it.
func writeTooManyFactorAttempts(writer http.ResponseWriter, err error) {
	var limitError *TooManyFactorAttemptsError
	if errors.As(err, &limitError) {
		// Rounded up, so that a client retrying on time is never refused again.
		writer.Header().Set("Retry-After", strconv.FormatInt(int64(math.Ceil(limitError.RetryAfter.Seconds())), 10))
	}
	httperror.Write(writer, http.StatusTooManyRequests, httperror.Response{
		Error: "rate_limited", Reason: "too_many_factor_attempts", Parameter: "code", Message: ErrTooManyFactorAttempts.Error(),
	})
}

func (handler *Handler) enrol(writer http.ResponseWriter, request *http.Request) {
	claims, authenticated := handler.authenticate(writer, request)
	if !authenticated {
		return
	}
	var body enrolRequest
	if !bodyDecoder.Decode(writer, request, &body) {
		return
	}

	enrolment, err := handler.service.Enrol(request.Context(), callerOf(claims), EnrolRequest(body))
	switch {
	case writeFactorError(writer, err):
	case errors.Is(err, ErrUnknownFactorType):
		httperror.Write(writer, http.StatusBadRequest, httperror.Response{
			Error: "invalid_request", Reason: "unknown_factor_type", Message: ErrUnknownFactorType.Error(),
			Parameter: "factor_type", Expected: factorTypes, Suggestion: suggest.Closest(body.FactorType, factorTypes),
		})
	case errors.Is(err, ErrInvalidFriendlyName):
		httperror.Write(writer, http.StatusBadRequest, httperror.Response{
			Error: "invalid_request", Reason: "friendly_name_too_long", Message: ErrInvalidFriendlyName.Error(), Parameter: "friendly_name",
		})
	case errors.Is(err, ErrFactorNameTaken):
		httperror.Write(writer, http.StatusConflict, httperror.Response{
			Error: "factor_name_taken", Message: ErrFactorNameTaken.Error(), Parameter: "friendly_name",
		})
	case errors.Is(err, ErrTooManyFactors):
		writeError(writer, http.StatusUnprocessableEntity, "too_many_factors", ErrTooManyFactors.Error())
	case err != nil:
		writeInternalError(writer, request, err)
	default:
		writeJSON(writer, http.StatusOK, enrolmentResponse{
			ID: enrolment.Factor.ID, FactorType: enrolment.Factor.Type, FriendlyName: enrolment.Factor.FriendlyName,
			TOTP: totpEnrolment{Secret: enrolment.Secret, URI: enrolment.URI, QRCode: enrolment.QRCode},
		})
	}
}

func (handler *Handler) challenge(writer http.ResponseWriter, request *http.Request) {
	claims, authenticated := handler.authenticate(writer, request)
	if !authenticated {
		return
	}

	challenge, err := handler.service.Challenge(request.Context(), callerOf(claims), request.PathValue("id"))
	switch {
	case writeFactorError(writer, err):
	case err != nil:
		writeInternalError(writer, request, err)
	default:
		writeJSON(writer, http.StatusOK, challengeResponse{ID: challenge.ID, ExpiresAt: challenge.ExpiresAt.Unix()})
	}
}

func (handler *Handler) verifyFactor(writer http.ResponseWriter, request *http.Request) {
	claims, authenticated := handler.authenticate(writer, request)
	if !authenticated {
		return
	}
	var body verifyFactorRequest
	if !bodyDecoder.Decode(writer, request, &body) {
		return
	}

	signedIn, err := handler.service.VerifyFactor(request.Context(), callerOf(claims), request.PathValue("id"), body.ChallengeID, body.Code)
	switch {
	case writeFactorError(writer, err):
	case errors.Is(err, ErrMFAVerificationFailed):
		parameter := "code"
		if reasonOf(err) != ErrWrongTOTPCode.Reason {
			parameter = "challenge_id"
		}
		httperror.Write(writer, http.StatusBadRequest, httperror.Response{
			Error: "mfa_verification_failed", Reason: reasonOf(err), Message: err.Error(), Parameter: parameter,
		})
	case err != nil:
		writeInternalError(writer, request, err)
	default:
		writeJSON(writer, http.StatusOK, newSessionResponse(signedIn))
	}
}

func (handler *Handler) unenrol(writer http.ResponseWriter, request *http.Request) {
	claims, authenticated := handler.authenticate(writer, request)
	if !authenticated {
		return
	}

	err := handler.service.Unenrol(request.Context(), callerOf(claims), request.PathValue("id"))
	switch {
	case writeFactorError(writer, err):
	case err != nil:
		writeInternalError(writer, request, err)
	default:
		writer.WriteHeader(http.StatusNoContent)
	}
}

// signInAnonymously creates an anonymous user and answers their session.
func (handler *Handler) signInAnonymously(writer http.ResponseWriter, request *http.Request) {
	var body struct {
		Data Metadata `json:"data"`
	}
	if !bodyDecoder.Decode(writer, request, &body) {
		return
	}

	signedIn, err := handler.service.SignInAnonymously(request.Context(), body.Data)
	var metadataError *MetadataError
	switch {
	case errors.Is(err, ErrAnonymousSignInDisabled):
		writeError(writer, http.StatusForbidden, "anonymous_sign_in_disabled", ErrAnonymousSignInDisabled.Error())
	case errors.As(err, &metadataError):
		httperror.Write(writer, http.StatusBadRequest, httperror.Response{
			Error: "invalid_request", Reason: metadataError.Reason, Message: metadataError.Message, Parameter: metadataError.Field,
		})
	case err != nil:
		writeInternalError(writer, request, err)
	default:
		writeJSON(writer, http.StatusCreated, newSessionResponse(signedIn))
	}
}
