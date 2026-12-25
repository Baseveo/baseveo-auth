package account

import (
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"github.com/baseveo/baseveo-auth/internal/accesstoken"
	"github.com/baseveo/baseveo-go/httperror"
)

// Headers that only the gateway sets: it removes every X-Baseveo-* header a client sends.
const (
	// applicationHeader names the application whose key the gateway checked.
	applicationHeader = "X-Baseveo-Application"
	// claimsHeader holds the claims of the caller, which CheckSession gave for an application.
	claimsHeader = "X-Baseveo-Claims"
	// internalHeader comes with the gateway's own calls, never with a forwarded request.
	internalHeader = "X-Baseveo-Internal"
	internalValue  = "gateway"
)

type checkSessionRequest struct {
	Credential string `json:"credential"`
}

type checkSessionResponse struct {
	Claims accesstoken.Claims `json:"claims"`
}

type applicationSessionBody struct {
	Credential string `json:"credential"`
	// ExpiresAt is the session's absolute end, for the cookie's Max-Age.
	ExpiresAt string `json:"expires_at"`
}

type applicationSessionResponse struct {
	User    userResponse           `json:"user"`
	Session applicationSessionBody `json:"session"`
}

func newApplicationSessionResponse(user User, session ApplicationSession) applicationSessionResponse {
	return applicationSessionResponse{
		User:    newUserResponse(user),
		Session: applicationSessionBody{Credential: session.Credential, ExpiresAt: session.ExpiresAt.UTC().Format(time.RFC3339)},
	}
}

// serviceFor returns the service that signs users in the way the caller expects: with a
// credential for the server of an application, with tokens otherwise.
func (handler *Handler) serviceFor(request *http.Request) *Service {
	if application := request.Header.Get(applicationHeader); application != "" {
		return handler.service.ForApplication(application)
	}
	return handler.service
}

// checkSession answers the gateway, which asks on every request of an application. The refusal
// carries the reason that the gateway passes on.
func (handler *Handler) checkSession(writer http.ResponseWriter, request *http.Request) {
	if request.Header.Get(internalHeader) != internalValue {
		// A forwarded request: the route does not exist for clients.
		httperror.Write(writer, http.StatusNotFound, httperror.Response{
			Error: "not_found", Reason: "unknown_route", Message: "no route " + request.Method + " " + request.URL.Path,
		})
		return
	}
	var body checkSessionRequest
	if !bodyDecoder.Decode(writer, request, &body) {
		return
	}

	claims, err := handler.service.CheckSession(request.Context(), request.Header.Get(applicationHeader), body.Credential)
	switch {
	case errors.Is(err, ErrInvalidSession):
		writeInvalidSession(writer, err)
	case err != nil:
		writeInternalError(writer, request, err)
	default:
		writeJSON(writer, http.StatusOK, checkSessionResponse{Claims: claims})
	}
}

// authenticateApplication reads the caller that CheckSession described to the gateway.
func authenticateApplication(writer http.ResponseWriter, request *http.Request) (accesstoken.Claims, bool) {
	var claims accesstoken.Claims
	// Without a session, the gateway sends no claims. With an access token, they name no
	// credential: an application acts through its own sessions only.
	err := json.Unmarshal([]byte(request.Header.Get(claimsHeader)), &claims)
	if err != nil || claims.Subject == "" || claims.SessionID == "" || claims.CredentialID == "" {
		writeInvalidSession(writer, ErrUnknownSession)
		return accesstoken.Claims{}, false
	}
	return claims, true
}

func writeInvalidSession(writer http.ResponseWriter, err error) {
	refusal := ErrUnknownSession
	errors.As(err, &refusal)
	httperror.Write(writer, http.StatusUnauthorized, httperror.Response{Error: "invalid_session", Reason: refusal.Reason, Message: refusal.Message})
}
