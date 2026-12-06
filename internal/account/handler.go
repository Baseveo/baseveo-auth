package account

import (
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/baseveo/baseveo-auth/internal/accesstoken"
)

const maximumRequestBodyBytes = 1 << 20

// AccessTokenVerifier checks access tokens presented as bearer tokens.
type AccessTokenVerifier interface {
	Verify(value string) (accesstoken.Claims, error)
}

// Handler serves the account HTTP API.
type Handler struct {
	service  *Service
	verifier AccessTokenVerifier
}

// NewHandler returns the HTTP API for service.
func NewHandler(service *Service, verifier AccessTokenVerifier) *Handler {
	return &Handler{service: service, verifier: verifier}
}

// Register mounts the routes. They have no /auth/v1 prefix: the gateway strips it before forwarding.
func (handler *Handler) Register(router *http.ServeMux) {
	router.HandleFunc("POST /signup", handler.signUp)
	router.HandleFunc("POST /token", handler.token)
	router.HandleFunc("GET /user", handler.currentUser)
	router.HandleFunc("PUT /user", handler.updateUser)
	router.HandleFunc("POST /logout", handler.signOut)
	router.HandleFunc("POST /verify", handler.verify)
	router.HandleFunc("POST /resend", handler.resend)
	router.HandleFunc("POST /recover", handler.recover)
	router.HandleFunc("POST /otp", handler.requestMagicLink)
	router.HandleFunc("GET /authorize", handler.authorize)
	router.HandleFunc("GET /callback", handler.callback)
	handler.registerAdmin(router)
}

type credentialsRequest struct {
	Email    string `json:"email"`
	Password string `json:"password"`
}

type refreshRequest struct {
	RefreshToken string `json:"refresh_token"`
}

type authCodeRequest struct {
	AuthCode     string `json:"auth_code"`
	CodeVerifier string `json:"code_verifier"`
}

// verifyRequest carries either the token of an email link, or the address and the code of the email.
type verifyRequest struct {
	Type  string `json:"type"`
	Token string `json:"token"`
	Email string `json:"email"`
	Code  string `json:"code"`
}

type emailRequest struct {
	Email string `json:"email"`
}

type magicLinkRequest struct {
	Email string `json:"email"`
	// CreateUser defaults to true when absent.
	CreateUser *bool `json:"create_user"`
}

type updateUserRequest struct {
	Password string `json:"password"`
}

type userResponse struct {
	ID               string     `json:"id"`
	Email            string     `json:"email"`
	CreatedAt        time.Time  `json:"created_at"`
	EmailConfirmedAt *time.Time `json:"email_confirmed_at"`
}

type confirmationSentResponse struct {
	ConfirmationSent bool `json:"confirmation_sent"`
}

type sessionResponse struct {
	AccessToken  string       `json:"access_token"`
	TokenType    string       `json:"token_type"`
	ExpiresIn    int64        `json:"expires_in"`
	ExpiresAt    int64        `json:"expires_at"`
	RefreshToken string       `json:"refresh_token"`
	User         userResponse `json:"user"`
}

type errorResponse struct {
	Error   string `json:"error"`
	Message string `json:"message"`
}

func (handler *Handler) signUp(writer http.ResponseWriter, request *http.Request) {
	var body credentialsRequest
	if !decodeBody(writer, request, &body) {
		return
	}

	result, err := handler.service.SignUp(request.Context(), body.Email, body.Password)
	switch {
	case errors.Is(err, ErrInvalidEmail):
		writeError(writer, http.StatusUnprocessableEntity, "invalid_email", ErrInvalidEmail.Error())
	case errors.Is(err, ErrWeakPassword):
		writeError(writer, http.StatusUnprocessableEntity, "weak_password", err.Error())
	case errors.Is(err, ErrEmailTaken):
		writeError(writer, http.StatusConflict, "email_taken", ErrEmailTaken.Error())
	case err != nil:
		writeInternalError(writer, request, err)
	case result.Session == nil:
		writeJSON(writer, http.StatusAccepted, confirmationSentResponse{ConfirmationSent: true})
	default:
		writeJSON(writer, http.StatusCreated, newSessionResponse(*result.Session))
	}
}

// token follows the OAuth 2.0 token endpoint shape: the grant type is chosen by grant_type.
func (handler *Handler) token(writer http.ResponseWriter, request *http.Request) {
	var (
		signedIn SignedIn
		err      error
	)

	switch request.URL.Query().Get("grant_type") {
	case "password":
		var body credentialsRequest
		if !decodeBody(writer, request, &body) {
			return
		}
		signedIn, err = handler.service.SignInWithPassword(request.Context(), body.Email, body.Password)
	case "refresh_token":
		var body refreshRequest
		if !decodeBody(writer, request, &body) {
			return
		}
		signedIn, err = handler.service.Refresh(request.Context(), body.RefreshToken)
	case "pkce":
		var body authCodeRequest
		if !decodeBody(writer, request, &body) {
			return
		}
		signedIn, err = handler.service.ExchangeAuthCode(request.Context(), body.AuthCode, body.CodeVerifier)
	default:
		writeError(writer, http.StatusBadRequest, "unsupported_grant_type", "grant_type must be password, refresh_token or pkce")
		return
	}

	switch {
	case errors.Is(err, ErrInvalidCredentials), errors.Is(err, ErrInvalidRefreshToken), errors.Is(err, ErrInvalidAuthCode):
		writeError(writer, http.StatusBadRequest, "invalid_grant", err.Error())
	case errors.Is(err, ErrEmailNotConfirmed):
		writeError(writer, http.StatusBadRequest, "email_not_confirmed", ErrEmailNotConfirmed.Error())
	case err != nil:
		writeInternalError(writer, request, err)
	default:
		writeJSON(writer, http.StatusOK, newSessionResponse(signedIn))
	}
}

func (handler *Handler) currentUser(writer http.ResponseWriter, request *http.Request) {
	claims, authenticated := handler.authenticate(writer, request)
	if !authenticated {
		return
	}

	user, err := handler.service.CurrentUser(request.Context(), claims.Subject)
	switch {
	case errors.Is(err, ErrUserNotFound):
		// The token is genuine but its user was deleted since.
		writeUnauthorized(writer)
	case err != nil:
		writeInternalError(writer, request, err)
	default:
		writeJSON(writer, http.StatusOK, newUserResponse(user))
	}
}

func (handler *Handler) updateUser(writer http.ResponseWriter, request *http.Request) {
	claims, authenticated := handler.authenticate(writer, request)
	if !authenticated {
		return
	}
	var body updateUserRequest
	if !decodeBody(writer, request, &body) {
		return
	}

	user, err := handler.service.ChangePassword(request.Context(), claims.Subject, claims.SessionID, body.Password)
	switch {
	case errors.Is(err, ErrWeakPassword):
		writeError(writer, http.StatusUnprocessableEntity, "weak_password", err.Error())
	case errors.Is(err, ErrUserNotFound):
		writeUnauthorized(writer)
	case err != nil:
		writeInternalError(writer, request, err)
	default:
		writeJSON(writer, http.StatusOK, newUserResponse(user))
	}
}

// verify exchanges the token of an email link for a session.
func (handler *Handler) verify(writer http.ResponseWriter, request *http.Request) {
	var body verifyRequest
	if !decodeBody(writer, request, &body) {
		return
	}
	purpose, known := PurposeForLinkType(body.Type)
	if !known {
		writeError(writer, http.StatusBadRequest, "invalid_request", "type must be signup, recovery or magiclink")
		return
	}

	var (
		signedIn SignedIn
		err      error
	)
	switch {
	case body.Token != "" && body.Code == "" && body.Email == "":
		signedIn, err = handler.service.Verify(request.Context(), purpose, body.Token)
	case body.Token == "" && body.Code != "" && body.Email != "":
		signedIn, err = handler.service.VerifyCode(request.Context(), purpose, body.Email, body.Code)
	default:
		writeError(writer, http.StatusBadRequest, "invalid_request", "send either token, or email and code")
		return
	}

	switch {
	case errors.Is(err, ErrInvalidLink):
		writeError(writer, http.StatusBadRequest, "invalid_link", ErrInvalidLink.Error())
	case err != nil:
		writeInternalError(writer, request, err)
	default:
		writeJSON(writer, http.StatusOK, newSessionResponse(signedIn))
	}
}

func (handler *Handler) resend(writer http.ResponseWriter, request *http.Request) {
	var body emailRequest
	if !decodeBody(writer, request, &body) {
		return
	}
	writeEmailResult(writer, request, handler.service.ResendConfirmation(request.Context(), body.Email))
}

func (handler *Handler) recover(writer http.ResponseWriter, request *http.Request) {
	var body emailRequest
	if !decodeBody(writer, request, &body) {
		return
	}
	writeEmailResult(writer, request, handler.service.RequestPasswordRecovery(request.Context(), body.Email))
}

func (handler *Handler) requestMagicLink(writer http.ResponseWriter, request *http.Request) {
	var body magicLinkRequest
	if !decodeBody(writer, request, &body) {
		return
	}
	createUser := body.CreateUser == nil || *body.CreateUser
	writeEmailResult(writer, request, handler.service.RequestMagicLink(request.Context(), body.Email, createUser))
}

// writeEmailResult answers 202 whether or not an email went out, so the response reveals no account.
func writeEmailResult(writer http.ResponseWriter, request *http.Request, err error) {
	switch {
	case errors.Is(err, ErrEmailDisabled):
		writeError(writer, http.StatusServiceUnavailable, "email_disabled", ErrEmailDisabled.Error())
	case errors.Is(err, ErrInvalidEmail):
		writeError(writer, http.StatusUnprocessableEntity, "invalid_email", ErrInvalidEmail.Error())
	case err != nil:
		writeInternalError(writer, request, err)
	default:
		writer.Header().Set("Cache-Control", "no-store")
		writer.WriteHeader(http.StatusAccepted)
	}
}

// authorize starts an OAuth sign-in. The browser comes here without an API key, so errors are
// shown as JSON rather than redirected: redirect_to is not trusted until it is checked.
func (handler *Handler) authorize(writer http.ResponseWriter, request *http.Request) {
	query := request.URL.Query()
	providerURL, err := handler.service.StartOAuth(request.Context(), OAuthStart{
		Provider:            query.Get("provider"),
		RedirectTo:          query.Get("redirect_to"),
		CodeChallenge:       query.Get("code_challenge"),
		CodeChallengeMethod: query.Get("code_challenge_method"),
	})
	switch {
	case errors.Is(err, ErrUnknownProvider):
		writeError(writer, http.StatusBadRequest, "unsupported_provider", ErrUnknownProvider.Error())
	case errors.Is(err, ErrRedirectNotAllowed):
		writeError(writer, http.StatusBadRequest, "invalid_redirect", ErrRedirectNotAllowed.Error())
	case errors.Is(err, ErrInvalidCodeChallenge):
		writeError(writer, http.StatusBadRequest, "invalid_request", ErrInvalidCodeChallenge.Error())
	case err != nil:
		writeInternalError(writer, request, err)
	default:
		redirect(writer, request, providerURL)
	}
}

// callback is where the provider sends the browser back.
func (handler *Handler) callback(writer http.ResponseWriter, request *http.Request) {
	query := request.URL.Query()
	applicationURL, err := handler.service.FinishOAuth(request.Context(), query.Get("state"), query.Get("code"), query.Get("error"))

	var oauthError *OAuthError
	switch {
	case errors.Is(err, ErrInvalidOAuthState):
		writeError(writer, http.StatusBadRequest, "invalid_state", ErrInvalidOAuthState.Error())
	case errors.As(err, &oauthError):
		if oauthError.Code == OAuthServerError {
			slog.ErrorContext(request.Context(), "OAuth sign-in failed", "error", oauthError.Err)
		}
		redirect(writer, request, oauthError.RedirectURL)
	case err != nil:
		writeInternalError(writer, request, err)
	default:
		redirect(writer, request, applicationURL)
	}
}

// redirect sends the browser on without letting the URL, which carries a state or code, be
// cached or leak through the Referer header of the next page.
func redirect(writer http.ResponseWriter, request *http.Request, target string) {
	writer.Header().Set("Cache-Control", "no-store")
	writer.Header().Set("Referrer-Policy", "no-referrer")
	// The request never picks target: it is the provider URL built from configuration, or a
	// redirect_to that StartOAuth checked against the allowed origins before storing it.
	http.Redirect(writer, request, target, http.StatusFound) //nolint:gosec // G710: target is never taken from the request, see above
}

func (handler *Handler) signOut(writer http.ResponseWriter, request *http.Request) {
	claims, authenticated := handler.authenticate(writer, request)
	if !authenticated {
		return
	}

	if err := handler.service.SignOut(request.Context(), claims.SessionID); err != nil {
		writeInternalError(writer, request, err)
		return
	}
	writer.WriteHeader(http.StatusNoContent)
}

func (handler *Handler) authenticate(writer http.ResponseWriter, request *http.Request) (accesstoken.Claims, bool) {
	value, found := strings.CutPrefix(request.Header.Get("Authorization"), "Bearer ")
	if !found || value == "" {
		writeUnauthorized(writer)
		return accesstoken.Claims{}, false
	}

	claims, err := handler.verifier.Verify(value)
	if err != nil {
		writeUnauthorized(writer)
		return accesstoken.Claims{}, false
	}
	return claims, true
}

func decodeBody(writer http.ResponseWriter, request *http.Request, target any) bool {
	decoder := json.NewDecoder(http.MaxBytesReader(writer, request.Body, maximumRequestBodyBytes))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		writeError(writer, http.StatusBadRequest, "invalid_request", "request body must be a JSON object with the expected fields")
		return false
	}
	return true
}

func newSessionResponse(signedIn SignedIn) sessionResponse {
	return sessionResponse{
		AccessToken:  signedIn.AccessToken,
		TokenType:    "bearer",
		ExpiresIn:    int64(signedIn.AccessTokenExpiresAt.Sub(signedIn.AccessTokenIssuedAt).Seconds()),
		ExpiresAt:    signedIn.AccessTokenExpiresAt.Unix(),
		RefreshToken: signedIn.RefreshToken,
		User:         newUserResponse(signedIn.User),
	}
}

func newUserResponse(user User) userResponse {
	response := userResponse{ID: user.ID, Email: user.Email, CreatedAt: user.CreatedAt.UTC()}
	if !user.EmailConfirmedAt.IsZero() {
		confirmedAt := user.EmailConfirmedAt.UTC()
		response.EmailConfirmedAt = &confirmedAt
	}
	return response
}

func writeUnauthorized(writer http.ResponseWriter) {
	writer.Header().Set("WWW-Authenticate", `Bearer error="invalid_token"`)
	writeError(writer, http.StatusUnauthorized, "invalid_token", "missing, invalid or expired access token")
}

func writeInternalError(writer http.ResponseWriter, request *http.Request, err error) {
	slog.ErrorContext(request.Context(), "request failed", "path", request.URL.Path, "error", err)
	writeError(writer, http.StatusInternalServerError, "internal_error", "internal error")
}

func writeError(writer http.ResponseWriter, status int, code, message string) {
	writeJSON(writer, status, errorResponse{Error: code, Message: message})
}

func writeJSON(writer http.ResponseWriter, status int, body any) {
	writer.Header().Set("Content-Type", "application/json")
	// Responses carry tokens or account data: no cache may keep them.
	writer.Header().Set("Cache-Control", "no-store")
	writer.WriteHeader(status)
	if err := json.NewEncoder(writer).Encode(body); err != nil {
		slog.Warn("response not written", "error", err)
	}
}
