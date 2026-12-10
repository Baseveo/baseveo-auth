package account

// ReasonError is an error with the precise reason the API reports for it (decision 0016). It
// unwraps to its Kind, so callers that only need the broad error keep using errors.Is on it.
type ReasonError struct {
	Kind    error
	Reason  string
	Message string
}

func (reasonError *ReasonError) Error() string {
	return reasonError.Message
}

func (reasonError *ReasonError) Unwrap() error {
	return reasonError.Kind
}

// Precise refusals of a refresh token. Only the holder of the token can see them, so telling
// them apart reveals nothing about other accounts.
var (
	ErrUnknownRefreshToken = &ReasonError{Kind: ErrInvalidRefreshToken, Reason: "unknown_refresh_token", Message: "unknown refresh token"}
	ErrRefreshTokenExpired = &ReasonError{Kind: ErrInvalidRefreshToken, Reason: "refresh_token_expired", Message: "refresh token expired: sign in again"}
	ErrSessionRevoked      = &ReasonError{Kind: ErrInvalidRefreshToken, Reason: "session_revoked", Message: "the session was signed out: sign in again"}
	// ErrRefreshTokenReplayed revokes the session too: a token used twice was probably stolen.
	ErrRefreshTokenReplayed = &ReasonError{
		Kind: ErrInvalidRefreshToken, Reason: "refresh_token_reused",
		Message: "refresh token already used: the session was signed out in case it was stolen",
	}
)

// Precise refusals of an email link. The link token is a long random secret, so only the
// person who received the email can see them. Codes, which are guessable with the address, get
// ErrWrongCode in every case instead.
var (
	ErrUnknownLink = &ReasonError{Kind: ErrInvalidLink, Reason: "unknown_link", Message: "unknown link, or replaced by a newer email"}
	ErrLinkUsed    = &ReasonError{Kind: ErrInvalidLink, Reason: "link_used", Message: "this link was already used"}
	ErrLinkExpired = &ReasonError{Kind: ErrInvalidLink, Reason: "link_expired", Message: "this link has expired: ask for a new one"}
	// ErrWrongCode covers a wrong, expired or exhausted code and an unknown address alike, so
	// that the answer never says whether an account exists.
	ErrWrongCode = &ReasonError{Kind: ErrInvalidLink, Reason: "invalid_code", Message: "invalid or expired code"}
)

// Precise refusals of an OAuth authorization code.
var (
	ErrUnknownAuthCode = &ReasonError{
		Kind: ErrInvalidAuthCode, Reason: "invalid_auth_code", Message: "invalid, used or expired authorization code",
	}
	// ErrCodeVerifierMismatch spends the code too: a wrong verifier may be a guess.
	ErrCodeVerifierMismatch = &ReasonError{
		Kind: ErrInvalidAuthCode, Reason: "code_verifier_mismatch",
		Message: "code_verifier does not match the code_challenge: start the sign-in again",
	}
)

// ErrEmailRedirectNotWeb refuses an application address (myapp://) as the redirect_to of an
// email link: see emailRedirect.
var ErrEmailRedirectNotWeb = &ReasonError{
	Kind: ErrRedirectNotAllowed, Reason: "redirect_not_web",
	Message: "email links only open http or https addresses: use a universal link or an app link for a mobile application",
}

// Reasons a password breaks the strength rules.
const (
	ReasonPasswordTooShort      = "password_too_short"
	ReasonPasswordTooLong       = "password_too_long"
	ReasonPasswordTooCommon     = "password_too_common"
	ReasonPasswordContainsEmail = "password_contains_email"
)
