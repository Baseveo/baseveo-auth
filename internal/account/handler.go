package account

import (
	"encoding/json"
	"errors"
	"log/slog"
	"math"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/baseveo/baseveo-auth/internal/accesstoken"
	"github.com/baseveo/baseveo-auth/internal/mailqueue"
	"github.com/baseveo/baseveo-go/httperror"
	"github.com/baseveo/baseveo-go/suggest"
)

// bodyDecoder reads request bodies, capped at 1 MiB.
var bodyDecoder = httperror.BodyDecoder{ErrorCode: "invalid_request", MaxBytes: 1 << 20}

// grantTypes are the values POST /token accepts in grant_type, in the order errors list them.
var grantTypes = []string{"password", "refresh_token", "pkce"}

// applicationGrantTypes are those of an application's server, whose sessions have no token to
// refresh.
var applicationGrantTypes = []string{"password", "pkce"}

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
	router.HandleFunc("POST /reauthenticate", handler.reauthenticate)
	router.HandleFunc("POST /logout", handler.signOut)
	router.HandleFunc("POST /verify", handler.verify)
	router.HandleFunc("POST /resend", handler.resend)
	router.HandleFunc("POST /recover", handler.recover)
	router.HandleFunc("POST /otp", handler.requestMagicLink)
	router.HandleFunc("GET /authorize", handler.authorize)
	router.HandleFunc("GET /callback", handler.callback)
	// Apple sends the browser back with a form POST.
	router.HandleFunc("POST /callback", handler.callback)
	router.HandleFunc("GET /settings", handler.settings)
	router.HandleFunc("POST /anonymous", handler.signInAnonymously)
	handler.registerFactors(router)
	router.HandleFunc("GET /session", handler.currentSession)
	router.HandleFunc("POST /realtime-token", handler.realtimeToken)
	// For the gateway only, see checkSession.
	router.HandleFunc("POST /internal/sessions/resolve", handler.checkSession)
	handler.registerAdmin(router)
}

type credentialsRequest struct {
	Email    string `json:"email"`
	Password string `json:"password"`
}

type signUpRequest struct {
	Email    string `json:"email"`
	Password string `json:"password"`
	// Data becomes the user's user_metadata.
	Data Metadata `json:"data"`
	// RedirectTo is the page the confirmation link opens instead of SITE_URL.
	RedirectTo string `json:"redirect_to"`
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

// emailRequest asks for a link by email; RedirectTo is the page it opens instead of SITE_URL.
type emailRequest struct {
	Email      string `json:"email"`
	RedirectTo string `json:"redirect_to"`
}

type magicLinkRequest struct {
	Email string `json:"email"`
	// CreateUser defaults to true when absent.
	CreateUser *bool `json:"create_user"`
	// Data becomes the user_metadata of a user created here.
	Data       Metadata `json:"data"`
	RedirectTo string   `json:"redirect_to"`
}

type updateUserRequest struct {
	Password *string  `json:"password"`
	Email    *string  `json:"email"`
	Data     Metadata `json:"data"`
	// RedirectTo is the page the email change link opens instead of SITE_URL.
	RedirectTo string `json:"redirect_to"`
	// CurrentPassword and Nonce, a code from POST /reauthenticate, are fresh proofs that a
	// password or email change may come with.
	CurrentPassword string `json:"current_password"`
	Nonce           string `json:"nonce"`
}

// messageResponse answers a request that succeeded without anything else to return.
type messageResponse struct {
	Message string `json:"message"`
}

type userResponse struct {
	ID string `json:"id"`
	// Email is null for an anonymous user.
	Email            *string          `json:"email"`
	NewEmail         *string          `json:"new_email"`
	CreatedAt        time.Time        `json:"created_at"`
	UpdatedAt        time.Time        `json:"updated_at"`
	EmailConfirmedAt *time.Time       `json:"email_confirmed_at"`
	LastSignInAt     *time.Time       `json:"last_sign_in_at"`
	BannedUntil      *time.Time       `json:"banned_until"`
	DeletedAt        *time.Time       `json:"deleted_at"`
	UserMetadata     Metadata         `json:"user_metadata"`
	AppMetadata      Metadata         `json:"app_metadata"`
	IsAnonymous      bool             `json:"is_anonymous"`
	Factors          []factorResponse `json:"factors"`
}

type settingsResponse struct {
	Providers                 []string `json:"providers"`
	SignUpEnabled             bool     `json:"signup_enabled"`
	EmailEnabled              bool     `json:"email_enabled"`
	EmailConfirmationRequired bool     `json:"email_confirmation_required"`
	MFAEnabled                bool     `json:"mfa_enabled"`
	AnonymousSignInEnabled    bool     `json:"anonymous_sign_in_enabled"`
	PasswordMinLength         int      `json:"password_min_length"`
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

// reasonOf gives the precise reason of an error, or "" when its kind says it all.
func reasonOf(err error) string {
	var reasonError *ReasonError
	if errors.As(err, &reasonError) {
		return reasonError.Reason
	}
	return ""
}

// writeCredentialsError answers the refusals of a new email, password, metadata or redirect_to,
// at sign-up and in the administration routes. It reports false when err is none of them.
func writeCredentialsError(writer http.ResponseWriter, err error) bool {
	var (
		metadataError *MetadataError
		newEmailError *NewEmailError
	)
	switch {
	case errors.As(err, &metadataError):
		httperror.Write(writer, http.StatusBadRequest, httperror.Response{
			Error: "invalid_request", Reason: metadataError.Reason, Message: metadataError.Message, Parameter: metadataError.Field,
		})
	case errors.As(err, &newEmailError):
		httperror.Write(writer, http.StatusUnprocessableEntity, httperror.Response{Error: "invalid_email", Message: ErrInvalidEmail.Error(), Parameter: "new_email"})
	case errors.Is(err, ErrInvalidEmail):
		httperror.Write(writer, http.StatusUnprocessableEntity, httperror.Response{Error: "invalid_email", Message: ErrInvalidEmail.Error(), Parameter: "email"})
	case errors.Is(err, ErrWeakPassword):
		writeWeakPassword(writer, err)
	case errors.Is(err, ErrEmailTaken):
		httperror.Write(writer, http.StatusConflict, httperror.Response{Error: "email_taken", Message: ErrEmailTaken.Error(), Parameter: "email"})
	case errors.Is(err, ErrRedirectNotAllowed):
		writeInvalidRedirect(writer, err)
	default:
		return false
	}
	return true
}

// writeInvalidRedirect refuses the redirect_to of a request, with reason redirect_not_web for an
// application address in an email link.
func writeInvalidRedirect(writer http.ResponseWriter, err error) {
	httperror.Write(writer, http.StatusBadRequest, httperror.Response{
		Error: "invalid_redirect", Reason: reasonOf(err), Message: err.Error(), Parameter: "redirect_to",
	})
}

func writeWeakPassword(writer http.ResponseWriter, err error) {
	httperror.Write(writer, http.StatusUnprocessableEntity, httperror.Response{
		Error: "weak_password", Reason: reasonOf(err), Message: err.Error(), Parameter: "password",
	})
}

func (handler *Handler) signUp(writer http.ResponseWriter, request *http.Request) {
	var body signUpRequest
	if !bodyDecoder.Decode(writer, request, &body) {
		return
	}

	result, err := handler.serviceFor(request).SignUp(request.Context(), body.Email, body.Password, body.Data, body.RedirectTo)
	switch {
	case errors.Is(err, ErrSignUpDisabled):
		writeError(writer, http.StatusForbidden, "signup_disabled", ErrSignUpDisabled.Error())
	case writeSessionRevoked(writer, err):
	case writeCredentialsError(writer, err):
	case writeEmailUnavailable(writer, err):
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

	grantType, accepted := request.URL.Query().Get("grant_type"), grantTypes
	if request.Header.Get(applicationHeader) != "" {
		accepted = applicationGrantTypes
	}
	if !slices.Contains(accepted, grantType) {
		httperror.Write(writer, http.StatusBadRequest, httperror.Response{
			Error:      "unsupported_grant_type",
			Message:    "grant_type must be " + strings.Join(accepted[:len(accepted)-1], ", ") + " or " + accepted[len(accepted)-1],
			Parameter:  "grant_type",
			Expected:   accepted,
			Suggestion: suggest.Closest(grantType, accepted),
		})
		return
	}
	switch grantType {
	case "password":
		var body credentialsRequest
		if !bodyDecoder.Decode(writer, request, &body) {
			return
		}
		signedIn, err = handler.serviceFor(request).SignInWithPassword(request.Context(), body.Email, body.Password)
	case "refresh_token":
		var body refreshRequest
		if !bodyDecoder.Decode(writer, request, &body) {
			return
		}
		signedIn, err = handler.service.Refresh(request.Context(), body.RefreshToken)
	default: // pkce
		var body authCodeRequest
		if !bodyDecoder.Decode(writer, request, &body) {
			return
		}
		signedIn, err = handler.serviceFor(request).ExchangeAuthCode(request.Context(), body.AuthCode, body.CodeVerifier)
	}

	switch {
	case errors.Is(err, ErrTooManySignInAttempts):
		// Counted by address, whether or not it has an account, so this reveals no account either.
		writeRetryAfter(writer, err)
		httperror.Write(writer, http.StatusTooManyRequests, httperror.Response{
			Error: "rate_limited", Reason: "too_many_sign_in_attempts", Message: ErrTooManySignInAttempts.Error(),
		})
	case errors.Is(err, ErrInvalidCredentials):
		// One reason for an unknown email and a wrong password: the answer reveals no account.
		httperror.Write(writer, http.StatusBadRequest, httperror.Response{Error: "invalid_grant", Reason: "invalid_credentials", Message: err.Error()})
	case errors.Is(err, ErrInvalidRefreshToken), errors.Is(err, ErrInvalidAuthCode):
		httperror.Write(writer, http.StatusBadRequest, httperror.Response{Error: "invalid_grant", Reason: reasonOf(err), Message: err.Error()})
	case errors.Is(err, ErrEmailNotConfirmed):
		writeError(writer, http.StatusBadRequest, "email_not_confirmed", ErrEmailNotConfirmed.Error())
	case errors.Is(err, ErrUserBanned):
		writeError(writer, http.StatusForbidden, "user_banned", ErrUserBanned.Error())
	case errors.Is(err, ErrUserNotFound):
		// The account was deleted between the authorization code and its exchange.
		httperror.Write(writer, http.StatusBadRequest, httperror.Response{Error: "invalid_grant", Reason: "user_not_found", Message: ErrUserNotFound.Error()})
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
		writeUnauthorized(writer, request, "user_not_found")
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
	if !bodyDecoder.Decode(writer, request, &body) {
		return
	}
	if body.Password == nil && body.Email == nil && body.Data == nil {
		httperror.Write(writer, http.StatusBadRequest, httperror.Response{
			Error: "invalid_request", Reason: "empty_update", Message: "send at least one of password, email and data",
			Expected: []string{"password", "email", "data"},
		})
		return
	}

	updated, err := handler.service.UpdateUser(request.Context(), NewCaller(claims), UserUpdate(body))
	switch {
	case writeCredentialsError(writer, err):
	case errors.Is(err, ErrInsufficientAAL):
		writeInsufficientAAL(writer)
	case errors.Is(err, ErrReauthenticationNeeded):
		httperror.Write(writer, http.StatusUnauthorized, httperror.Response{
			Error: "reauthentication_needed", Message: ErrReauthenticationNeeded.Error(), Expected: []string{"current_password", "nonce"},
		})
	case errors.Is(err, ErrReauthenticationNotValid):
		parameter := "nonce"
		if body.CurrentPassword != "" {
			parameter = "current_password"
		}
		httperror.Write(writer, http.StatusBadRequest, httperror.Response{
			Error: "reauthentication_not_valid", Message: ErrReauthenticationNotValid.Error(), Parameter: parameter,
		})
	case errors.Is(err, ErrTooManyCodeAttempts):
		writeTooManyCodeAttempts(writer, err)
	case errors.Is(err, ErrTooManySignInAttempts):
		writeRetryAfter(writer, err)
		httperror.Write(writer, http.StatusTooManyRequests, httperror.Response{
			Error: "rate_limited", Reason: "too_many_sign_in_attempts", Message: ErrTooManySignInAttempts.Error(),
		})
	case errors.Is(err, ErrAnonymousUser):
		httperror.Write(writer, http.StatusUnprocessableEntity, httperror.Response{
			Error: "anonymous_user", Message: "give an email address and confirm it before choosing a password", Parameter: "password",
		})
	case writeEmailUnavailable(writer, err):
	case errors.Is(err, ErrTooManyEmails):
		seconds := strconv.Itoa(int(minimumEmailInterval.Seconds()))
		writer.Header().Set("Retry-After", seconds)
		httperror.Write(writer, http.StatusTooManyRequests, httperror.Response{
			Error: "rate_limited", Reason: "email_sent_recently", Parameter: "email",
			Message: "an email change link was sent less than " + seconds + " seconds ago",
		})
	case errors.Is(err, ErrInvalidSession):
		writeInvalidSession(writer, err)
	case errors.Is(err, ErrUserNotFound):
		writeUnauthorized(writer, request, "user_not_found")
	case err != nil:
		writeInternalError(writer, request, err)
	case updated.ApplicationSession != nil:
		writeJSON(writer, http.StatusOK, newApplicationSessionResponse(updated.User, *updated.ApplicationSession))
	default:
		writeJSON(writer, http.StatusOK, newUserResponse(updated.User))
	}
}

// reauthenticate emails the caller a code that a password or email change accepts as nonce.
func (handler *Handler) reauthenticate(writer http.ResponseWriter, request *http.Request) {
	claims, authenticated := handler.authenticate(writer, request)
	if !authenticated {
		return
	}

	err := handler.service.Reauthenticate(request.Context(), NewCaller(claims))
	switch {
	case writeEmailUnavailable(writer, err):
	case errors.Is(err, ErrAnonymousUser):
		writeError(writer, http.StatusUnprocessableEntity, "anonymous_user", "an anonymous user has no address to send a code to")
	case errors.Is(err, ErrTooManyEmails):
		seconds := strconv.Itoa(int(minimumEmailInterval.Seconds()))
		writer.Header().Set("Retry-After", seconds)
		httperror.Write(writer, http.StatusTooManyRequests, httperror.Response{
			Error: "rate_limited", Reason: "email_sent_recently", Message: "a reauthentication code was sent less than " + seconds + " seconds ago",
		})
	case errors.Is(err, ErrUserNotFound):
		writeUnauthorized(writer, request, "user_not_found")
	case err != nil:
		writeInternalError(writer, request, err)
	default:
		writer.WriteHeader(http.StatusAccepted)
	}
}

// verify exchanges the token of an email link for a session.
func (handler *Handler) verify(writer http.ResponseWriter, request *http.Request) {
	var body verifyRequest
	if !bodyDecoder.Decode(writer, request, &body) {
		return
	}
	purpose, known := PurposeForLinkType(body.Type)
	if !known {
		writeUnknownLinkType(writer, body.Type)
		return
	}

	var (
		signedIn SignedIn
		err      error
	)
	switch {
	case body.Token != "" && body.Code == "" && body.Email == "":
		signedIn, err = handler.serviceFor(request).Verify(request.Context(), purpose, body.Token)
	case body.Token == "" && body.Code != "" && body.Email != "":
		signedIn, err = handler.serviceFor(request).VerifyCode(request.Context(), purpose, body.Email, body.Code)
	default:
		httperror.Write(writer, http.StatusBadRequest, httperror.Response{
			Error:    "invalid_request",
			Reason:   "invalid_field_combination",
			Message:  "send either token, or email and code",
			Expected: []string{"token", "email, code"},
		})
		return
	}

	switch {
	case writeSessionRevoked(writer, err):
	case errors.Is(err, ErrInvalidLink):
		httperror.Write(writer, http.StatusBadRequest, httperror.Response{Error: "invalid_link", Reason: reasonOf(err), Message: err.Error()})
	case errors.Is(err, ErrTooManyCodeAttempts):
		writeTooManyCodeAttempts(writer, err)
	case errors.Is(err, ErrUserNotFound):
		// The account the link was sent to has been deleted since.
		httperror.Write(writer, http.StatusBadRequest, httperror.Response{Error: "invalid_link", Reason: "unknown_link", Message: ErrUnknownLink.Error()})
	case errors.Is(err, ErrEmailTaken):
		// Only the owner of the new address can get here, and they know it has an account.
		httperror.Write(writer, http.StatusConflict, httperror.Response{Error: "email_taken", Message: ErrEmailTaken.Error()})
	case errors.Is(err, ErrUserBanned):
		writeError(writer, http.StatusForbidden, "user_banned", ErrUserBanned.Error())
	case errors.Is(err, ErrOtherAddressMustConfirm):
		// The first of the two addresses of a secure email change: no session yet.
		writeJSON(writer, http.StatusOK, messageResponse{Message: ErrOtherAddressMustConfirm.Error()})
	case err != nil:
		writeInternalError(writer, request, err)
	default:
		writeJSON(writer, http.StatusOK, newSessionResponse(signedIn))
	}
}

// writeRetryAfter tells, when err is an *AttemptLimitError, when to try again.
func writeRetryAfter(writer http.ResponseWriter, err error) {
	var limitError *AttemptLimitError
	if errors.As(err, &limitError) {
		// Rounded up, so that a client retrying on time is never refused again.
		writer.Header().Set("Retry-After", strconv.FormatInt(int64(math.Ceil(limitError.RetryAfter.Seconds())), 10))
	}
}

// writeTooManyCodeAttempts answers a code refused by the per-account limit. The
// precise reason reveals that someone guessed codes, but only to a caller who already knows the
// address and sends codes for it.
func writeTooManyCodeAttempts(writer http.ResponseWriter, err error) {
	var limitError *TooManyCodeAttemptsError
	if errors.As(err, &limitError) {
		// Rounded up, so that a client retrying on time is never refused again.
		writer.Header().Set("Retry-After", strconv.FormatInt(int64(math.Ceil(limitError.RetryAfter.Seconds())), 10))
	}
	httperror.Write(writer, http.StatusTooManyRequests, httperror.Response{
		Error: "rate_limited", Reason: "too_many_code_attempts", Parameter: "code", Message: ErrTooManyCodeAttempts.Error(),
	})
}

func (handler *Handler) resend(writer http.ResponseWriter, request *http.Request) {
	var body emailRequest
	if !bodyDecoder.Decode(writer, request, &body) {
		return
	}
	writeEmailResult(writer, request, handler.service.ResendConfirmation(request.Context(), body.Email, body.RedirectTo))
}

func (handler *Handler) recover(writer http.ResponseWriter, request *http.Request) {
	var body emailRequest
	if !bodyDecoder.Decode(writer, request, &body) {
		return
	}
	writeEmailResult(writer, request, handler.service.RequestPasswordRecovery(request.Context(), body.Email, body.RedirectTo))
}

func (handler *Handler) requestMagicLink(writer http.ResponseWriter, request *http.Request) {
	var body magicLinkRequest
	if !bodyDecoder.Decode(writer, request, &body) {
		return
	}
	createUser := body.CreateUser == nil || *body.CreateUser
	writeEmailResult(writer, request, handler.service.RequestMagicLink(request.Context(), body.Email, createUser, body.Data, body.RedirectTo))
}

// writeUnknownLinkType refuses a link type, listing the accepted ones.
func writeUnknownLinkType(writer http.ResponseWriter, linkType string) {
	httperror.Write(writer, http.StatusBadRequest, httperror.Response{
		Error:      "invalid_request",
		Reason:     "unknown_link_type",
		Message:    "type must be one of " + strings.Join(LinkTypeNames, ", "),
		Parameter:  "type",
		Expected:   LinkTypeNames,
		Suggestion: suggest.Closest(linkType, LinkTypeNames),
	})
}

// writeEmailResult answers 202 whether or not an email went out, so the response reveals no account.
func writeEmailResult(writer http.ResponseWriter, request *http.Request, err error) {
	var metadataError *MetadataError
	switch {
	case errors.As(err, &metadataError):
		httperror.Write(writer, http.StatusBadRequest, httperror.Response{
			Error: "invalid_request", Reason: metadataError.Reason, Message: metadataError.Message, Parameter: metadataError.Field,
		})
	case writeEmailUnavailable(writer, err):
	case errors.Is(err, ErrInvalidEmail):
		httperror.Write(writer, http.StatusUnprocessableEntity, httperror.Response{Error: "invalid_email", Message: ErrInvalidEmail.Error(), Parameter: "email"})
	case errors.Is(err, ErrRedirectNotAllowed):
		writeInvalidRedirect(writer, err)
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
		httperror.Write(writer, http.StatusBadRequest, httperror.Response{
			Error:      "unsupported_provider",
			Message:    ErrUnknownProvider.Error(),
			Parameter:  "provider",
			Expected:   providers,
			Suggestion: suggest.Closest(query.Get("provider"), providers),
		})
	case errors.Is(err, ErrRedirectNotAllowed):
		httperror.Write(writer, http.StatusBadRequest, httperror.Response{Error: "invalid_redirect", Message: ErrRedirectNotAllowed.Error(), Parameter: "redirect_to"})
	case errors.Is(err, ErrInvalidCodeChallenge):
		parameter, expected := "code_challenge", []string(nil)
		if query.Get("code_challenge_method") != "S256" {
			parameter, expected = "code_challenge_method", []string{"S256"}
		}
		httperror.Write(writer, http.StatusBadRequest, httperror.Response{
			Error: "invalid_request", Reason: "invalid_code_challenge", Message: ErrInvalidCodeChallenge.Error(),
			Parameter: parameter, Expected: expected,
		})
	case err != nil:
		writeInternalError(writer, request, err)
	default:
		redirect(writer, request, providerURL)
	}
}

// maximumCallbackFormBytes bounds the form that Apple posts to the callback: a code, a state, an
// ID token and the user's name.
const maximumCallbackFormBytes = 64 << 10

// callback is where the provider sends the browser back.
func (handler *Handler) callback(writer http.ResponseWriter, request *http.Request) {
	parameters := request.URL.Query()
	if request.Method == http.MethodPost {
		request.Body = http.MaxBytesReader(writer, request.Body, maximumCallbackFormBytes)
		if err := request.ParseForm(); err != nil {
			httperror.Write(writer, http.StatusBadRequest, httperror.Response{Error: "invalid_request", Message: "the callback must be a form of at most 64 KiB"})
			return
		}
		parameters = request.PostForm
	}
	applicationURL, err := handler.service.FinishOAuth(request.Context(), OAuthCallback{
		State: parameters.Get("state"), Code: parameters.Get("code"), Error: parameters.Get("error"), User: parameters.Get("user"),
	})

	var oauthError *OAuthError
	switch {
	case errors.Is(err, ErrInvalidOAuthState):
		httperror.Write(writer, http.StatusBadRequest, httperror.Response{Error: "invalid_state", Message: ErrInvalidOAuthState.Error(), Parameter: "state"})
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
	status := http.StatusFound
	if request.Method == http.MethodPost {
		// 303 tells the browser to follow with a GET, after Apple's form POST to the callback.
		status = http.StatusSeeOther
	}
	http.Redirect(writer, request, target, status) //nolint:gosec // G710: target is never taken from the request, see above
}

func (handler *Handler) signOut(writer http.ResponseWriter, request *http.Request) {
	claims, authenticated := handler.authenticate(writer, request)
	if !authenticated {
		return
	}
	scope := request.URL.Query().Get("scope")
	if scope == "" {
		scope = string(SignOutLocal)
	}
	if !slices.Contains(SignOutScopes, scope) {
		httperror.Write(writer, http.StatusBadRequest, httperror.Response{
			Error: "invalid_request", Reason: "unknown_scope", Message: "scope must be one of " + strings.Join(SignOutScopes, ", "),
			Parameter: "scope", Expected: SignOutScopes, Suggestion: suggest.Closest(scope, SignOutScopes),
		})
		return
	}

	if err := handler.service.SignOut(request.Context(), claims.Subject, claims.SessionID, SignOutScope(scope)); err != nil {
		writeInternalError(writer, request, err)
		return
	}
	writer.WriteHeader(http.StatusNoContent)
}

// settings tells applications which sign-in options to show. It is public: the gateway lets
// the anon key through, and the configured providers are visible on any sign-in page anyway.
func (handler *Handler) settings(writer http.ResponseWriter, _ *http.Request) {
	writeJSON(writer, http.StatusOK, settingsResponse(handler.service.Settings()))
}

func (handler *Handler) authenticate(writer http.ResponseWriter, request *http.Request) (accesstoken.Claims, bool) {
	if request.Header.Get(applicationHeader) != "" {
		return authenticateApplication(writer, request)
	}
	value, found := strings.CutPrefix(request.Header.Get("Authorization"), "Bearer ")
	if !found || value == "" {
		writeUnauthorized(writer, request, "missing_token")
		return accesstoken.Claims{}, false
	}

	claims, err := handler.verifier.Verify(value)
	switch {
	case errors.Is(err, accesstoken.ErrTokenExpired):
		writeUnauthorized(writer, request, "token_expired")
		return accesstoken.Claims{}, false
	case err != nil:
		writeUnauthorized(writer, request, "invalid_token")
		return accesstoken.Claims{}, false
	}
	return claims, true
}

// newSessionResponse gives a credential to the server of an application, and tokens otherwise.
func newSessionResponse(signedIn SignedIn) any {
	if signedIn.ApplicationSession != nil {
		return newApplicationSessionResponse(signedIn.User, *signedIn.ApplicationSession)
	}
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
	response := userResponse{
		ID:               user.ID,
		CreatedAt:        user.CreatedAt.UTC(),
		UpdatedAt:        user.UpdatedAt.UTC(),
		EmailConfirmedAt: optionalTime(user.EmailConfirmedAt),
		LastSignInAt:     optionalTime(user.LastSignInAt),
		BannedUntil:      optionalTime(user.BannedUntil),
		DeletedAt:        optionalTime(user.DeletedAt),
		UserMetadata:     user.UserMetadata.orEmpty(),
		AppMetadata:      user.AppMetadata.orEmpty(),
		IsAnonymous:      user.IsAnonymous,
		Factors:          make([]factorResponse, len(user.Factors)),
	}
	for index, factor := range user.Factors {
		response.Factors[index] = newFactorResponse(factor)
	}
	if user.Email != "" {
		response.Email = &user.Email
	}
	if user.NewEmail != "" {
		response.NewEmail = &user.NewEmail
	}
	return response
}

// optionalTime gives null in JSON for the zero time.
func optionalTime(value time.Time) *time.Time {
	if value.IsZero() {
		return nil
	}
	utc := value.UTC()
	return &utc
}

// writeUnauthorized refuses the access token. reason tells a client whether refreshing the
// session can help (token_expired) or not.
func writeUnauthorized(writer http.ResponseWriter, request *http.Request, reason string) {
	if request.Header.Get(applicationHeader) != "" {
		// The session was valid when the gateway checked it: it ended, or its user was deleted, since.
		writeInvalidSession(writer, ErrApplicationSessionEnded)
		return
	}
	writer.Header().Set("WWW-Authenticate", `Bearer error="invalid_token"`)
	httperror.Write(writer, http.StatusUnauthorized, httperror.Response{
		Error: "invalid_token", Reason: reason, Message: "missing, invalid or expired access token",
	})
}

func writeInternalError(writer http.ResponseWriter, request *http.Request, err error) {
	slog.ErrorContext(request.Context(), "request failed", "path", request.URL.Path, "error", err)
	writeError(writer, http.StatusInternalServerError, "internal_error", "internal error")
}

func writeError(writer http.ResponseWriter, status int, code, message string) {
	httperror.Write(writer, status, httperror.Response{Error: code, Message: message})
}

// WithJSONErrors serves router with JSON errors for requests no route serves, and forbids caches
// from keeping any response: they carry tokens or account data. A handler that may be cached,
// such as the JWKS, sets its own Cache-Control over this one.
func WithJSONErrors(router *http.ServeMux) http.Handler {
	jsonErrors := httperror.WithJSONErrors(router)
	return http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		writer.Header().Set("Cache-Control", "no-store")
		jsonErrors.ServeHTTP(writer, request)
	})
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

// emailQueueRetryAfter is when a request refused by a full email queue is worth sending again.
const emailQueueRetryAfter = time.Minute

// writeEmailUnavailable answers a request that needs to send an email when none can be, and
// returns false for any other error. Neither answer depends on the account.
func writeEmailUnavailable(writer http.ResponseWriter, err error) bool {
	switch {
	case errors.Is(err, ErrEmailDisabled):
		writeError(writer, http.StatusServiceUnavailable, "email_disabled", ErrEmailDisabled.Error())
	case errors.Is(err, mailqueue.ErrFull):
		writer.Header().Set("Retry-After", strconv.Itoa(int(emailQueueRetryAfter.Seconds())))
		writeError(writer, http.StatusServiceUnavailable, "email_queue_full", mailqueue.ErrFull.Error()+": try again later")
	default:
		return false
	}
	return true
}
