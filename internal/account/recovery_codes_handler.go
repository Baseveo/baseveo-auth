package account

import (
	"errors"
	"net/http"
	"time"

	"github.com/baseveo/baseveo-go/httperror"
)

type recoveryCodesResponse struct {
	Codes []string `json:"codes"`
}

type recoveryCodesStatusResponse struct {
	Remaining int        `json:"remaining"`
	CreatedAt *time.Time `json:"created_at"`
}

type verifyRecoveryCodeRequest struct {
	Code string `json:"code"`
}

func (handler *Handler) generateRecoveryCodes(writer http.ResponseWriter, request *http.Request) {
	claims, authenticated := handler.authenticate(writer, request)
	if !authenticated {
		return
	}

	codes, err := handler.service.GenerateRecoveryCodes(request.Context(), NewCaller(claims))
	switch {
	case writeFactorError(writer, request, err):
	case errors.Is(err, ErrNoVerifiedFactor):
		writeError(writer, http.StatusUnprocessableEntity, "no_verified_factor", ErrNoVerifiedFactor.Error())
	case err != nil:
		writeInternalError(writer, request, err)
	default:
		writeJSON(writer, http.StatusOK, recoveryCodesResponse{Codes: codes})
	}
}

func (handler *Handler) describeRecoveryCodes(writer http.ResponseWriter, request *http.Request) {
	claims, authenticated := handler.authenticate(writer, request)
	if !authenticated {
		return
	}

	codes, err := handler.service.DescribeRecoveryCodes(request.Context(), NewCaller(claims))
	switch {
	case writeFactorError(writer, request, err):
	case err != nil:
		writeInternalError(writer, request, err)
	default:
		response := recoveryCodesStatusResponse{Remaining: codes.Remaining}
		if !codes.CreatedAt.IsZero() {
			createdAt := codes.CreatedAt.UTC()
			response.CreatedAt = &createdAt
		}
		writeJSON(writer, http.StatusOK, response)
	}
}

func (handler *Handler) verifyRecoveryCode(writer http.ResponseWriter, request *http.Request) {
	claims, authenticated := handler.authenticate(writer, request)
	if !authenticated {
		return
	}
	var body verifyRecoveryCodeRequest
	if !bodyDecoder.Decode(writer, request, &body) {
		return
	}

	signedIn, err := handler.service.VerifyRecoveryCode(request.Context(), NewCaller(claims), body.Code)
	switch {
	case writeFactorError(writer, request, err):
	case errors.Is(err, ErrMFAVerificationFailed):
		httperror.Write(writer, http.StatusBadRequest, httperror.Response{
			Error: "mfa_verification_failed", Reason: reasonOf(err), Message: err.Error(), Parameter: "code",
		})
	case err != nil:
		writeInternalError(writer, request, err)
	default:
		writeJSON(writer, http.StatusOK, newSessionResponse(signedIn))
	}
}
