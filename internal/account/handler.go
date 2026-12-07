package account

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/baseveo/baseveo-auth/internal/accesstoken"
	"github.com/baseveo/baseveo-auth/internal/suggest"
)

const maximumRequestBodyBytes = 1 << 20

// grantTypes are the values POST /token accepts in grant_type, in the order errors list them.
var grantTypes = []string{"password", "refresh_token", "pkce"}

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

// errorResponse is the error format of decision 0016: error and message always, every other
// field only when it has a value.
type errorResponse struct {
	Error      string   `json:"error"`
	Reason     string   `json:"reason,omitempty"`
	Message    string   `json:"message"`
	Parameter  string   `json:"parameter,omitempty"`
	Position   int      `json:"position,omitempty"`
	Expected   []string `json:"expected,omitempty"`
	Suggestion string   `json:"suggestion,omitempty"`
}

// reasonOf gives the precise reason of an error, or "" when its kind says it all.
func reasonOf(err error) string {
	var reasonError *ReasonError
	if errors.As(err, &reasonError) {
		return reasonError.Reason
	}
	return ""
}

// writeCredentialsError answers the refusals of a new email and password, at sign-up and when
// an administrator creates a user. It reports false when err is none of them.
func writeCredentialsError(writer http.ResponseWriter, err error) bool {
	switch {
	case errors.Is(err, ErrInvalidEmail):
		writeResponse(writer, http.StatusUnprocessableEntity, errorResponse{Error: "invalid_email", Message: ErrInvalidEmail.Error(), Parameter: "email"})
	case errors.Is(err, ErrWeakPassword):
		writeWeakPassword(writer, err)
	case errors.Is(err, ErrEmailTaken):
		writeResponse(writer, http.StatusConflict, errorResponse{Error: "email_taken", Message: ErrEmailTaken.Error(), Parameter: "email"})
	default:
		return false
	}
	return true
}

func writeWeakPassword(writer http.ResponseWriter, err error) {
	writeResponse(writer, http.StatusUnprocessableEntity, errorResponse{
		Error: "weak_password", Reason: reasonOf(err), Message: err.Error(), Parameter: "password",
	})
}

func (handler *Handler) signUp(writer http.ResponseWriter, request *http.Request) {
	var body credentialsRequest
	if !decodeBody(writer, request, &body) {
		return
	}

	result, err := handler.service.SignUp(request.Context(), body.Email, body.Password)
	switch {
	case writeCredentialsError(writer, err):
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
		grantType := request.URL.Query().Get("grant_type")
		writeResponse(writer, http.StatusBadRequest, errorResponse{
			Error:      "unsupported_grant_type",
			Message:    "grant_type must be password, refresh_token or pkce",
			Parameter:  "grant_type",
			Expected:   grantTypes,
			Suggestion: suggest.Closest(grantType, grantTypes),
		})
		return
	}

	switch {
	case errors.Is(err, ErrInvalidCredentials):
		// One reason for an unknown email and a wrong password: the answer reveals no account.
		writeResponse(writer, http.StatusBadRequest, errorResponse{Error: "invalid_grant", Reason: "invalid_credentials", Message: err.Error()})
	case errors.Is(err, ErrInvalidRefreshToken), errors.Is(err, ErrInvalidAuthCode):
		writeResponse(writer, http.StatusBadRequest, errorResponse{Error: "invalid_grant", Reason: reasonOf(err), Message: err.Error()})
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
		writeUnauthorized(writer, "user_not_found")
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
		writeWeakPassword(writer, err)
	case errors.Is(err, ErrUserNotFound):
		writeUnauthorized(writer, "user_not_found")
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
		writeResponse(writer, http.StatusBadRequest, errorResponse{
			Error:      "invalid_request",
			Reason:     "unknown_link_type",
			Message:    "type must be signup, recovery or magiclink",
			Parameter:  "type",
			Expected:   linkTypeNames,
			Suggestion: suggest.Closest(body.Type, linkTypeNames),
		})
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
		writeResponse(writer, http.StatusBadRequest, errorResponse{
			Error:    "invalid_request",
			Reason:   "invalid_field_combination",
			Message:  "send either token, or email and code",
			Expected: []string{"token", "email, code"},
		})
		return
	}

	switch {
	case errors.Is(err, ErrInvalidLink):
		writeResponse(writer, http.StatusBadRequest, errorResponse{Error: "invalid_link", Reason: reasonOf(err), Message: err.Error()})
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
		writeResponse(writer, http.StatusUnprocessableEntity, errorResponse{Error: "invalid_email", Message: ErrInvalidEmail.Error(), Parameter: "email"})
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
		// Configured providers are public: the application shows a button for each.
		providers := handler.service.OAuthProviderNames()
		writeResponse(writer, http.StatusBadRequest, errorResponse{
			Error:      "unsupported_provider",
			Message:    ErrUnknownProvider.Error(),
			Parameter:  "provider",
			Expected:   providers,
			Suggestion: suggest.Closest(query.Get("provider"), providers),
		})
	case errors.Is(err, ErrRedirectNotAllowed):
		writeResponse(writer, http.StatusBadRequest, errorResponse{Error: "invalid_redirect", Message: ErrRedirectNotAllowed.Error(), Parameter: "redirect_to"})
	case errors.Is(err, ErrInvalidCodeChallenge):
		parameter, expected := "code_challenge", []string(nil)
		if query.Get("code_challenge_method") != "S256" {
			parameter, expected = "code_challenge_method", []string{"S256"}
		}
		writeResponse(writer, http.StatusBadRequest, errorResponse{
			Error: "invalid_request", Reason: "invalid_code_challenge", Message: ErrInvalidCodeChallenge.Error(),
			Parameter: parameter, Expected: expected,
		})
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
		writeResponse(writer, http.StatusBadRequest, errorResponse{Error: "invalid_state", Message: ErrInvalidOAuthState.Error(), Parameter: "state"})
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
		writeUnauthorized(writer, "missing_token")
		return accesstoken.Claims{}, false
	}

	claims, err := handler.verifier.Verify(value)
	switch {
	case errors.Is(err, accesstoken.ErrTokenExpired):
		writeUnauthorized(writer, "token_expired")
		return accesstoken.Claims{}, false
	case err != nil:
		writeUnauthorized(writer, "invalid_token")
		return accesstoken.Claims{}, false
	}
	return claims, true
}

// decodeBody reads the JSON object of the request into target, a pointer to a struct. A body it
// cannot read gets an error that says what is wrong and where.
func decodeBody(writer http.ResponseWriter, request *http.Request, target any) bool {
	body, err := io.ReadAll(http.MaxBytesReader(writer, request.Body, maximumRequestBodyBytes))
	var tooLarge *http.MaxBytesError
	if errors.As(err, &tooLarge) {
		writeResponse(writer, http.StatusBadRequest, errorResponse{
			Error: "invalid_request", Reason: "body_too_large", Message: "request body must not exceed 1 MiB", Parameter: "body",
		})
		return false
	}
	if err != nil {
		writeResponse(writer, http.StatusBadRequest, errorResponse{Error: "invalid_request", Message: "request body could not be read"})
		return false
	}

	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		writeResponse(writer, http.StatusBadRequest, bodyError(body, target, err))
		return false
	}
	return true
}

func bodyError(body []byte, target any, err error) errorResponse {
	invalidJSON := errorResponse{Error: "invalid_request", Reason: "invalid_json", Message: "request body must be a JSON object", Parameter: "body"}
	var syntaxError *json.SyntaxError
	var typeError *json.UnmarshalTypeError
	switch {
	case errors.As(err, &syntaxError):
		if syntaxError.Offset > 0 && int(syntaxError.Offset) <= len(body) {
			invalidJSON.Position = utf8.RuneCount(body[:syntaxError.Offset])
		}
		return invalidJSON
	case errors.As(err, &typeError) && typeError.Field != "":
		return errorResponse{
			Error:     "invalid_request",
			Reason:    "invalid_field_type",
			Message:   fmt.Sprintf("field %q must be %s", typeError.Field, describeType(typeError.Type)),
			Parameter: typeError.Field,
		}
	}
	// encoding/json has no typed error for an unknown field, only this stable message.
	if quoted, found := strings.CutPrefix(err.Error(), "json: unknown field "); found {
		name, unquoteErr := strconv.Unquote(quoted)
		if unquoteErr == nil {
			fields := jsonFields(target)
			return errorResponse{
				Error:      "invalid_request",
				Reason:     "unknown_field",
				Message:    fmt.Sprintf("unknown field %q", name),
				Parameter:  name,
				Expected:   fields,
				Suggestion: suggest.Closest(name, fields),
			}
		}
	}
	// An empty body, an array or a string: not an object at all.
	return invalidJSON
}

// jsonFields lists the JSON names of the fields of the struct target points to, in order.
func jsonFields(target any) []string {
	targetType := reflect.TypeOf(target)
	for targetType.Kind() == reflect.Pointer {
		targetType = targetType.Elem()
	}
	var names []string
	for field := range targetType.Fields() {
		name, _, _ := strings.Cut(field.Tag.Get("json"), ",")
		if name != "" && name != "-" && !slices.Contains(names, name) {
			names = append(names, name)
		}
	}
	return names
}

func describeType(valueType reflect.Type) string {
	for valueType.Kind() == reflect.Pointer {
		valueType = valueType.Elem()
	}
	switch valueType.Kind() {
	case reflect.String:
		return "a string"
	case reflect.Bool:
		return "true or false"
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64,
		reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64,
		reflect.Float32, reflect.Float64:
		return "a number"
	default:
		return "a " + valueType.Kind().String()
	}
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

// writeUnauthorized refuses the access token. reason tells a client whether refreshing the
// session can help (token_expired) or not.
func writeUnauthorized(writer http.ResponseWriter, reason string) {
	writer.Header().Set("WWW-Authenticate", `Bearer error="invalid_token"`)
	writeResponse(writer, http.StatusUnauthorized, errorResponse{
		Error: "invalid_token", Reason: reason, Message: "missing, invalid or expired access token",
	})
}

func writeInternalError(writer http.ResponseWriter, request *http.Request, err error) {
	slog.ErrorContext(request.Context(), "request failed", "path", request.URL.Path, "error", err)
	writeError(writer, http.StatusInternalServerError, "internal_error", "internal error")
}

func writeError(writer http.ResponseWriter, status int, code, message string) {
	writeResponse(writer, status, errorResponse{Error: code, Message: message})
}

func writeResponse(writer http.ResponseWriter, status int, response errorResponse) {
	// Messages may quote the request, such as its path; nosniff keeps browsers from rendering them.
	writer.Header().Set("X-Content-Type-Options", "nosniff")
	writeJSON(writer, status, response)
}

// WithJSONErrors serves router, and answers requests no route serves with a JSON error like
// every other error of the API, instead of the router's plain text.
func WithJSONErrors(router *http.ServeMux) http.Handler {
	return http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if _, pattern := router.Handler(request); pattern != "" {
			router.ServeHTTP(writer, request)
			return
		}
		writeUnmatched(writer, request, router)
	})
}

// writeUnmatched lets the router decide between 404 and 405, and which methods to put in
// Allow, then answers in JSON.
func writeUnmatched(writer http.ResponseWriter, request *http.Request, router *http.ServeMux) {
	outcome := &statusRecorder{header: http.Header{}}
	router.ServeHTTP(outcome, request)
	switch outcome.status {
	case http.StatusNotFound:
		writeResponse(writer, http.StatusNotFound, errorResponse{
			Error: "not_found", Reason: "unknown_route", Message: "no route " + request.Method + " " + request.URL.Path,
		})
	case http.StatusMethodNotAllowed:
		allow := outcome.header.Get("Allow")
		writer.Header().Set("Allow", allow)
		writeResponse(writer, http.StatusMethodNotAllowed, errorResponse{
			Error: "method_not_allowed", Message: request.Method + " is not accepted on " + request.URL.Path, Expected: strings.Split(allow, ", "),
		})
	default:
		// Redirects to the clean form of a path: nothing to translate.
		router.ServeHTTP(writer, request)
	}
}

// statusRecorder keeps the status and headers a handler writes, and drops its body.
type statusRecorder struct {
	header http.Header
	status int
}

func (recorder *statusRecorder) Header() http.Header { return recorder.header }

func (recorder *statusRecorder) WriteHeader(status int) { recorder.status = status }

func (recorder *statusRecorder) Write(body []byte) (int, error) {
	if recorder.status == 0 {
		recorder.status = http.StatusOK
	}
	return len(body), nil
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
