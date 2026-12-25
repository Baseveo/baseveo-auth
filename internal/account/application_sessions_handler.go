package account

import (
	"encoding/json"
	"errors"
	"log/slog"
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
	// AccessToken asks for a token too, for a call that goes to an edge function.
	AccessToken bool `json:"access_token"`
}

type checkSessionResponse struct {
	Claims      accesstoken.Claims `json:"claims"`
	AccessToken string             `json:"access_token,omitempty"`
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
	var token accesstoken.Token
	if err == nil && body.AccessToken {
		token, err = handler.service.FunctionToken(claims)
	}
	switch {
	case errors.Is(err, ErrInvalidSession):
		writeInvalidSession(writer, err)
	case err != nil:
		// Temporary, unlike a refusal: the browser must keep its cookie.
		slog.ErrorContext(request.Context(), "check session", "error", err)
		httperror.Write(writer, http.StatusServiceUnavailable, httperror.Response{
			Error: "session_check_unavailable", Message: "the session cannot be checked for now: try again",
		})
	default:
		writeJSON(writer, http.StatusOK, checkSessionResponse{Claims: claims, AccessToken: token.Value})
	}
}

type currentSessionResponse struct {
	User    userResponse  `json:"user"`
	Session assuranceBody `json:"session"`
}

type assuranceBody struct {
	AAL string               `json:"aal"`
	AMR []accesstoken.Method `json:"amr"`
}

// currentSession tells the server of an application how its user signed in, which other clients
// read in their access token. A page then knows whether to ask for a second factor.
func (handler *Handler) currentSession(writer http.ResponseWriter, request *http.Request) {
	if request.Header.Get(applicationHeader) == "" {
		writeMissingApplicationKey(writer, "only the server of an application reads its session here: read the access token instead")
		return
	}
	claims, authenticated := authenticateApplication(writer, request)
	if !authenticated {
		return
	}
	user, err := handler.service.CurrentUser(request.Context(), claims.Subject)
	switch {
	case errors.Is(err, ErrUserNotFound):
		// Deleted since the gateway checked the session.
		writeInvalidSession(writer, ErrUnknownSession)
	case err != nil:
		writeInternalError(writer, request, err)
	default:
		writeJSON(writer, http.StatusOK, currentSessionResponse{
			User: newUserResponse(user), Session: assuranceBody{AAL: claims.AAL, AMR: claims.AMR},
		})
	}
}

func writeMissingApplicationKey(writer http.ResponseWriter, message string) {
	httperror.Write(writer, http.StatusBadRequest, httperror.Response{
		Error: "invalid_request", Reason: "missing_application_key", Message: message,
	})
}

type realtimeTokenResponse struct {
	Token     string `json:"token"`
	ExpiresAt string `json:"expires_at"`
}

// realtimeToken is for the server of an application: other clients present their access token.
func (handler *Handler) realtimeToken(writer http.ResponseWriter, request *http.Request) {
	if request.Header.Get(applicationHeader) == "" {
		writeMissingApplicationKey(writer, "only the server of an application asks for a realtime token: use the access token instead")
		return
	}
	claims, authenticated := authenticateApplication(writer, request)
	if !authenticated {
		return
	}
	token, err := handler.service.RealtimeToken(claims)
	if err != nil {
		writeInternalError(writer, request, err)
		return
	}
	writeJSON(writer, http.StatusOK, realtimeTokenResponse{Token: token.Value, ExpiresAt: token.ExpiresAt.UTC().Format(time.RFC3339)})
}

// writeSessionRevoked answers a sign-in whose user had their sessions ended meanwhile. It reports
// whether err was that.
func writeSessionRevoked(writer http.ResponseWriter, err error) bool {
	if !errors.Is(err, ErrSessionRevoked) {
		return false
	}
	httperror.Write(writer, http.StatusBadRequest, httperror.Response{Error: "invalid_grant", Reason: ErrSessionRevoked.Reason, Message: ErrSessionRevoked.Message})
	return true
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
