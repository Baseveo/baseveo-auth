// Package config reads the auth service settings from environment variables.
package config

import (
	"errors"
	"fmt"
	"io/fs"
	"maps"
	netmail "net/mail"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/baseveo/baseveo-auth/internal/account"
	"github.com/baseveo/baseveo-auth/internal/emailtemplate"
	"github.com/baseveo/baseveo-auth/internal/encryption"
	"github.com/baseveo/baseveo-auth/internal/mail"
	"github.com/baseveo/baseveo-auth/internal/oauth"
	basetoken "github.com/baseveo/baseveo-go/accesstoken"
	"github.com/baseveo/baseveo-go/gatewayauth"
)

// Config holds the auth service settings.
type Config struct {
	Port        string
	DatabaseURL string
	// SigningKey signs access tokens; only this service holds it.
	SigningKey *basetoken.PrivateKey
	// OtherPublicKeys are still accepted, such as the previous key during a rotation.
	OtherPublicKeys []*basetoken.PublicKey
	// GatewaySecret is what the gateway sends to show that a request comes from it.
	GatewaySecret        string
	JWTIssuer            string
	AccessTokenLifetime  time.Duration
	RefreshTokenLifetime time.Duration
	// SSRSessionInactivity and SSRSessionLifetime limit the sessions of server-rendered
	// applications.
	SSRSessionInactivity time.Duration
	SSRSessionLifetime   time.Duration
	// SiteURL is the application page that email links and OAuth sign-ins lead to; nil when unset.
	SiteURL *url.URL
	// AdditionalRedirectURLs are other web origins, and mobile or desktop application addresses
	// (myapp://callback), that OAuth sign-ins may return to; email links may open the web ones.
	AdditionalRedirectURLs []*url.URL
	// Email is nil when SMTP_HOST is not set: the features that send email are then off.
	Email *EmailConfig
	// OAuth is nil when no provider is configured.
	OAuth *OAuthConfig
	// MFAKeys encrypts TOTP secrets and digests recovery codes; nil when no MFA key is set,
	// which turns second factors off.
	MFAKeys *encryption.Keyring
	// AnonymousSignInEnabled lets POST /anonymous create users without address or password.
	AnonymousSignInEnabled bool
	// SignUpEnabled lets people create their own account; when false, only invitations and the
	// administration routes create users.
	SignUpEnabled bool
	// PasswordMinLength is the fewest characters a password may have.
	PasswordMinLength int
	// SecureEmailChangeEnabled has both the current and the new address confirm an email
	// change; when false, the new address confirms it alone and the current one gets a notice.
	SecureEmailChangeEnabled bool
	// UnconfirmedUserRetention is how long an account that never confirmed its address nor
	// signed in is kept; zero keeps such accounts.
	UnconfirmedUserRetention time.Duration
}

// minimumUnconfirmedUserRetention is the lowest value of UNCONFIRMED_USER_RETENTION other than
// 0: the lifetime of the longest-lived email link. By default such accounts are kept: deleting
// accounts is the operator's choice.
const minimumUnconfirmedUserRetention = 24 * time.Hour

const (
	defaultEmailQueueLimit  = 10_000
	maximumEmailQueueLimit  = 1_000_000
	defaultEmailConcurrency = 4
	maximumEmailConcurrency = 100
	emailQueueKeyInfo       = "baseveo-auth email queue"
)

// EmailConfig holds the settings of the features that send email.
type EmailConfig struct {
	SMTP mail.SMTPSettings
	// QueueKey encrypts the emails waiting in the database. It is derived from JWT_SIGNING_KEY,
	// which every instance has and which already lets its holder open any session.
	QueueKey *encryption.Key
	// QueueLimit is how many emails may wait before requests that send one are refused.
	QueueLimit int
	// Concurrency is the most SMTP connections one instance opens at once.
	Concurrency          int
	ConfirmationRequired bool
	// Templates are the built-in templates, replaced file by file by those of EMAIL_TEMPLATES_DIR.
	Templates *emailtemplate.Set
}

// OAuthConfig holds the settings of OAuth sign-in.
type OAuthConfig struct {
	// PublicURL is the gateway's public address; providers send the browser back to it.
	PublicURL *url.URL
	// Providers maps provider names (google, github, microsoft) to Baseveo's client credentials
	// there.
	Providers map[string]oauth.Credentials
	// MicrosoftTenant says who may sign in with Microsoft; see oauth.MicrosoftSettings.
	MicrosoftTenant string
	// Apple is nil when Sign in with Apple is off.
	Apple *oauth.AppleSettings
	// OIDCProviders are the generic OpenID Connect providers, in the order of OAUTH_OIDC_PROVIDERS.
	OIDCProviders []oauth.OIDCSettings
}

// oauthProviders are the providers that can be configured, by name.
var oauthProviders = []string{"google", "github", "microsoft"}

// reservedProviderNames cannot name an OpenID Connect provider: they are the built-in providers
// and the other sign-in methods that app_metadata.provider can hold.
var reservedProviderNames = append([]string{"email", "anonymous", "apple"}, oauthProviders...)

// microsoftTenant matches the tenants Microsoft sign-in accepts: common, organizations,
// consumers, a tenant ID or a tenant domain.
var microsoftTenant = regexp.MustCompile(`^(common|organizations|consumers|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|([a-z0-9-]+\.)+[a-z]{2,})$`)

// oidcProviderName keeps names usable in environment variable names and URLs.
var oidcProviderName = regexp.MustCompile(`^[a-z][a-z0-9_]{0,31}$`)

// Port returns the port the service listens on. It needs no other setting, for the healthcheck
// command.
func Port(lookup func(string) (string, bool)) string {
	return valueOr(lookup, "PORT", "8001")
}

// Load reads the settings through lookup (os.LookupEnv in production) and reports every
// problem at once, so a misconfigured deployment is fixed in one pass. Files named by *_FILE
// settings are read from disk.
func Load(lookup func(string) (string, bool)) (Config, error) {
	return LoadFrom(lookup, os.ReadFile)
}

// LoadFrom is Load reading the files named by *_FILE settings through readFile.
func LoadFrom(lookup func(string) (string, bool), readFile func(string) ([]byte, error)) (Config, error) {
	var problems []error

	databaseURL := valueOr(lookup, "DATABASE_URL", "")
	if databaseURL == "" {
		problems = append(problems, errors.New("DATABASE_URL is required"))
	}

	signingKey, err := basetoken.ParsePrivateKey(valueOr(lookup, "JWT_SIGNING_KEY", ""))
	if err != nil {
		problems = append(problems, fmt.Errorf("JWT_SIGNING_KEY: %w (generate one with: auth generate-signing-key)", err))
	}
	var otherPublicKeys []*basetoken.PublicKey
	if encoded := valueOr(lookup, "JWT_PUBLIC_KEYS", ""); encoded != "" {
		otherPublicKeys, err = basetoken.ParsePublicKeys(encoded)
		if err != nil {
			problems = append(problems, fmt.Errorf("JWT_PUBLIC_KEYS: %w", err))
		}
	}

	gatewaySecret := valueOr(lookup, "GATEWAY_SECRET", "")
	if len(gatewaySecret) < gatewayauth.MinimumSecretBytes {
		problems = append(problems, fmt.Errorf("GATEWAY_SECRET must be at least %d bytes", gatewayauth.MinimumSecretBytes))
	}

	accessTokenLifetime, err := durationOr(lookup, "ACCESS_TOKEN_LIFETIME", 15*time.Minute)
	if err != nil {
		problems = append(problems, err)
	}
	refreshTokenLifetime, err := durationOr(lookup, "REFRESH_TOKEN_LIFETIME", 30*24*time.Hour)
	if err != nil {
		problems = append(problems, err)
	}

	ssrSessionInactivity, err := durationOr(lookup, "SSR_SESSION_INACTIVITY", account.DefaultApplicationSessionInactivity)
	if err != nil {
		problems = append(problems, err)
	}
	ssrSessionLifetime, err := durationOr(lookup, "SSR_SESSION_LIFETIME", account.DefaultApplicationSessionLifetime)
	if err != nil {
		problems = append(problems, err)
	}
	// Below twice the interval between two writes of the last use, an active session could end.
	if minimum := 2 * account.SessionActivityInterval; ssrSessionInactivity > 0 && ssrSessionInactivity < minimum {
		problems = append(problems, fmt.Errorf("SSR_SESSION_INACTIVITY must be at least %s", minimum))
	}
	if ssrSessionLifetime > 0 && ssrSessionInactivity > ssrSessionLifetime {
		problems = append(problems, errors.New("SSR_SESSION_INACTIVITY must not be longer than SSR_SESSION_LIFETIME"))
	}

	email, emailProblems := loadEmail(lookup)
	if email != nil {
		email.QueueKey, err = encryption.DeriveKey(valueOr(lookup, "JWT_SIGNING_KEY", ""), emailQueueKeyInfo)
		if err != nil {
			emailProblems = append(emailProblems, fmt.Errorf("derive the email queue key: %w", err))
		}
	}
	problems = append(problems, emailProblems...)
	oauthSettings, oauthProblems := loadOAuth(lookup)
	problems = append(problems, oauthProblems...)

	siteURL, err := absoluteURL(lookup, "SITE_URL")
	if err != nil {
		problems = append(problems, err)
	}
	needsSiteURL := valueOr(lookup, "SMTP_HOST", "") != "" || oauthSettings != nil || len(oauthProblems) > 0
	if siteURL == nil && err == nil && needsSiteURL {
		problems = append(problems, errors.New("SITE_URL must be an absolute http or https URL when SMTP_HOST or an OAuth provider is set: links and redirects open it"))
	}
	additionalRedirectURLs, redirectProblems := redirectURLs(lookup, "ADDITIONAL_REDIRECT_URLS")
	problems = append(problems, redirectProblems...)

	mfaKeys, mfaProblems := mfaKeyring(lookup, readFile)
	problems = append(problems, mfaProblems...)
	anonymousSignInEnabled, err := strconv.ParseBool(valueOr(lookup, "ANONYMOUS_SIGN_IN_ENABLED", "false"))
	if err != nil {
		problems = append(problems, errors.New("ANONYMOUS_SIGN_IN_ENABLED must be true or false"))
	}
	signUpEnabled, err := strconv.ParseBool(valueOr(lookup, "SIGNUP_ENABLED", "true"))
	if err != nil {
		problems = append(problems, errors.New("SIGNUP_ENABLED must be true or false"))
	}
	// Anonymous sign-in creates a user on every call, which a closed sign-up must not allow.
	if anonymousSignInEnabled && !signUpEnabled {
		problems = append(problems, errors.New("ANONYMOUS_SIGN_IN_ENABLED=true needs SIGNUP_ENABLED=true: anonymous sign-in creates users"))
	}

	passwordMinLength, err := strconv.Atoi(valueOr(lookup, "PASSWORD_MIN_LENGTH", strconv.Itoa(account.DefaultPasswordMinLength)))
	if err != nil || passwordMinLength < account.LowestPasswordMinLength || passwordMinLength > account.HighestPasswordMinLength {
		problems = append(problems, fmt.Errorf("PASSWORD_MIN_LENGTH must be a number from %d to %d", account.LowestPasswordMinLength, account.HighestPasswordMinLength))
	}

	secureEmailChangeEnabled, err := strconv.ParseBool(valueOr(lookup, "SECURE_EMAIL_CHANGE_ENABLED", "true"))
	if err != nil {
		problems = append(problems, errors.New("SECURE_EMAIL_CHANGE_ENABLED must be true or false"))
	}

	unconfirmedUserRetention, err := retention(lookup, "UNCONFIRMED_USER_RETENTION", 0, minimumUnconfirmedUserRetention)
	if err != nil {
		problems = append(problems, err)
	}

	if len(problems) > 0 {
		return Config{}, errors.Join(problems...)
	}

	return Config{
		Port:                     Port(lookup),
		DatabaseURL:              databaseURL,
		SigningKey:               signingKey,
		OtherPublicKeys:          otherPublicKeys,
		GatewaySecret:            gatewaySecret,
		JWTIssuer:                valueOr(lookup, "JWT_ISSUER", "baseveo-auth"),
		AccessTokenLifetime:      accessTokenLifetime,
		RefreshTokenLifetime:     refreshTokenLifetime,
		SSRSessionInactivity:     ssrSessionInactivity,
		SSRSessionLifetime:       ssrSessionLifetime,
		SiteURL:                  siteURL,
		AdditionalRedirectURLs:   additionalRedirectURLs,
		Email:                    email,
		OAuth:                    oauthSettings,
		MFAKeys:                  mfaKeys,
		AnonymousSignInEnabled:   anonymousSignInEnabled,
		SignUpEnabled:            signUpEnabled,
		PasswordMinLength:        passwordMinLength,
		SecureEmailChangeEnabled: secureEmailChangeEnabled,
		UnconfirmedUserRetention: unconfirmedUserRetention,
	}, nil
}

// loadOAuth reads OAUTH_<PROVIDER>_CLIENT_ID and _CLIENT_SECRET for each provider; a provider is
// on when both are set.
func loadOAuth(lookup func(string) (string, bool)) (*OAuthConfig, []error) {
	var problems []error
	providers := map[string]oauth.Credentials{}
	for _, name := range oauthProviders {
		prefix := "OAUTH_" + strings.ToUpper(name) + "_"
		credentials := oauth.Credentials{
			ClientID:     valueOr(lookup, prefix+"CLIENT_ID", ""),
			ClientSecret: valueOr(lookup, prefix+"CLIENT_SECRET", ""),
		}
		switch {
		case credentials.ClientID != "" && credentials.ClientSecret != "":
			providers[name] = credentials
		case credentials.ClientID != "" || credentials.ClientSecret != "":
			problems = append(problems, fmt.Errorf("%sCLIENT_ID and %sCLIENT_SECRET must be set together", prefix, prefix))
		}
	}
	oidcProviders, oidcProblems := loadOIDCProviders(lookup)
	problems = append(problems, oidcProblems...)
	apple, appleProblems := loadApple(lookup)
	problems = append(problems, appleProblems...)
	microsoftTenantName := strings.ToLower(valueOr(lookup, "OAUTH_MICROSOFT_TENANT", "common"))
	if !microsoftTenant.MatchString(microsoftTenantName) {
		problems = append(problems, errors.New("OAUTH_MICROSOFT_TENANT must be common, organizations, consumers, a tenant ID or a tenant domain"))
	}
	if len(providers) == 0 && len(oidcProviders) == 0 && apple == nil {
		return nil, problems
	}

	publicURL, err := absoluteURL(lookup, "PUBLIC_URL")
	if err != nil {
		problems = append(problems, err)
	}
	if publicURL == nil && err == nil {
		problems = append(problems, errors.New("PUBLIC_URL must be the gateway's public http or https URL when an OAuth provider is set: providers send the browser back to it"))
	}
	if len(problems) > 0 {
		return nil, problems
	}
	return &OAuthConfig{
		PublicURL: publicURL, Providers: providers, MicrosoftTenant: microsoftTenantName, Apple: apple, OIDCProviders: oidcProviders,
	}, nil
}

// loadApple reads OAUTH_APPLE_CLIENT_ID, _TEAM_ID, _KEY_ID and _PRIVATE_KEY; Sign in with Apple is
// on when any is set, and then needs all four.
func loadApple(lookup func(string) (string, bool)) (*oauth.AppleSettings, []error) {
	settings := oauth.AppleSettings{
		ClientID: valueOr(lookup, "OAUTH_APPLE_CLIENT_ID", ""),
		TeamID:   valueOr(lookup, "OAUTH_APPLE_TEAM_ID", ""),
		KeyID:    valueOr(lookup, "OAUTH_APPLE_KEY_ID", ""),
	}
	encodedKey := valueOr(lookup, "OAUTH_APPLE_PRIVATE_KEY", "")
	if settings.ClientID == "" && settings.TeamID == "" && settings.KeyID == "" && encodedKey == "" {
		return nil, nil
	}

	var problems []error
	if settings.ClientID == "" {
		problems = append(problems, errors.New("OAUTH_APPLE_CLIENT_ID must be the Services ID, such as com.example.web"))
	}
	if len(settings.TeamID) != 10 {
		problems = append(problems, errors.New("OAUTH_APPLE_TEAM_ID must be the 10-character team ID"))
	}
	if len(settings.KeyID) != 10 {
		problems = append(problems, errors.New("OAUTH_APPLE_KEY_ID must be the 10-character ID of the Sign in with Apple key"))
	}
	key, err := oauth.ParseApplePrivateKey(encodedKey)
	if err != nil {
		problems = append(problems, fmt.Errorf("OAUTH_APPLE_PRIVATE_KEY: %w", err))
	}
	if len(problems) > 0 {
		return nil, problems
	}
	settings.PrivateKey = key
	return &settings, nil
}

// loadOIDCProviders reads the providers named in OAUTH_OIDC_PROVIDERS, each configured by
// OAUTH_<NAME>_ISSUER, _CLIENT_ID, _CLIENT_SECRET and the optional _SCOPES.
func loadOIDCProviders(lookup func(string) (string, bool)) ([]oauth.OIDCSettings, []error) {
	var (
		providers []oauth.OIDCSettings
		problems  []error
		names     []string
	)
	for name := range strings.SplitSeq(valueOr(lookup, "OAUTH_OIDC_PROVIDERS", ""), ",") {
		name = strings.TrimSpace(name)
		switch {
		case name == "":
			continue
		case !oidcProviderName.MatchString(name):
			problems = append(problems, fmt.Errorf("OAUTH_OIDC_PROVIDERS: %q must be 1 to 32 lowercase letters, digits or underscores, starting with a letter", name))
			continue
		case slices.Contains(reservedProviderNames, name):
			problems = append(problems, fmt.Errorf("OAUTH_OIDC_PROVIDERS: %q is reserved; choose another name", name))
			continue
		case slices.Contains(names, name):
			problems = append(problems, fmt.Errorf("OAUTH_OIDC_PROVIDERS: %q is listed twice", name))
			continue
		}
		names = append(names, name)

		prefix := "OAUTH_" + strings.ToUpper(name) + "_"
		settings := oauth.OIDCSettings{
			Name:   name,
			Issuer: valueOr(lookup, prefix+"ISSUER", ""),
			Credentials: oauth.Credentials{
				ClientID:     valueOr(lookup, prefix+"CLIENT_ID", ""),
				ClientSecret: valueOr(lookup, prefix+"CLIENT_SECRET", ""),
			},
			Scopes: strings.FieldsFunc(valueOr(lookup, prefix+"SCOPES", ""), func(r rune) bool { return r == ',' || r == ' ' }),
		}
		providerProblems := len(problems)
		if issuer, err := url.Parse(settings.Issuer); err != nil || !oauth.SecureURL(settings.Issuer) || issuer.RawQuery != "" {
			problems = append(problems, fmt.Errorf("%sISSUER must be the provider's https issuer URL, without query (http is accepted on localhost only)", prefix))
		}
		if settings.Credentials.ClientID == "" || settings.Credentials.ClientSecret == "" {
			problems = append(problems, fmt.Errorf("%sCLIENT_ID and %sCLIENT_SECRET are required for provider %q", prefix, prefix, name))
		}
		if len(problems) == providerProblems {
			providers = append(providers, settings)
		}
	}
	return providers, problems
}

// absoluteURL reads an optional absolute http or https URL; unset gives nil.
func absoluteURL(lookup func(string) (string, bool), name string) (*url.URL, error) {
	value := valueOr(lookup, name, "")
	if value == "" {
		return nil, nil
	}
	parsed, err := url.Parse(value)
	if err != nil || (parsed.Scheme != "https" && parsed.Scheme != "http") || parsed.Host == "" {
		return nil, fmt.Errorf("%s must be an absolute http or https URL", name)
	}
	return parsed, nil
}

// unsafeRedirectSchemes are schemes that browsers run, read locally or hand to other software:
// a code sent to them would run as script or leave the application.
var unsafeRedirectSchemes = []string{
	"about", "blob", "chrome", "chrome-extension", "data", "file", "filesystem", "ftp", "intent",
	"javascript", "jar", "mailto", "moz-extension", "resource", "sms", "tel", "view-source",
	"vbscript", "ws", "wss",
}

// redirectURLs reads a comma-separated list of absolute http or https URLs and of application
// addresses with their own scheme (myapp://callback, com.example.app:/oauth), as RFC 8252
// describes for native applications.
func redirectURLs(lookup func(string) (string, bool), name string) ([]*url.URL, []error) {
	var (
		parsedURLs []*url.URL
		problems   []error
	)
	for value := range strings.SplitSeq(valueOr(lookup, name, ""), ",") {
		value = strings.TrimSpace(value)
		if value == "" {
			continue
		}
		parsed, err := url.Parse(value)
		switch {
		case err != nil || parsed.Scheme == "" || parsed.User != nil:
			problems = append(problems, fmt.Errorf("%s must hold absolute http or https URLs or application addresses such as myapp://callback, separated by commas: %q is neither", name, value))
		case parsed.Scheme == "http" || parsed.Scheme == "https":
			if parsed.Host == "" {
				problems = append(problems, fmt.Errorf("%s: %q has no host", name, value))
				continue
			}
			parsedURLs = append(parsedURLs, parsed)
		case slices.Contains(unsafeRedirectSchemes, parsed.Scheme):
			problems = append(problems, fmt.Errorf("%s: the %s scheme cannot receive OAuth codes; use the application's own scheme", name, parsed.Scheme))
		case parsed.Opaque != "":
			problems = append(problems, fmt.Errorf("%s: %q must be written %s://… or %s:/…", name, value, parsed.Scheme, parsed.Scheme))
		default:
			parsedURLs = append(parsedURLs, parsed)
		}
	}
	return parsedURLs, problems
}

func loadEmail(lookup func(string) (string, bool)) (*EmailConfig, []error) {
	var problems []error
	host := valueOr(lookup, "SMTP_HOST", "")
	// Required by default when emails can be sent: without it, sign-up reveals which addresses
	// have an account.
	confirmationRequired, err := strconv.ParseBool(valueOr(lookup, "EMAIL_CONFIRMATION_REQUIRED", strconv.FormatBool(host != "")))
	if err != nil {
		problems = append(problems, errors.New("EMAIL_CONFIRMATION_REQUIRED must be true or false"))
	}

	templatesDirectory := valueOr(lookup, "EMAIL_TEMPLATES_DIR", "")
	if host == "" {
		if confirmationRequired {
			problems = append(problems, errors.New("EMAIL_CONFIRMATION_REQUIRED needs SMTP_HOST, to send the confirmation links"))
		}
		if templatesDirectory != "" {
			problems = append(problems, errors.New("EMAIL_TEMPLATES_DIR needs SMTP_HOST, to send the emails"))
		}
		return nil, problems
	}

	templates := emailtemplate.Default()
	if templatesDirectory != "" {
		loaded, err := emailtemplate.Load(os.DirFS(templatesDirectory))
		if err != nil {
			problems = append(problems, fmt.Errorf("EMAIL_TEMPLATES_DIR: %w", err))
		}
		templates = loaded
	}

	port := valueOr(lookup, "SMTP_PORT", "587")
	if number, err := strconv.Atoi(port); err != nil || number < 1 || number > 65535 {
		problems = append(problems, errors.New("SMTP_PORT must be a port number"))
	}

	// Required unless turned off by name: opportunistic STARTTLS can be stripped by anyone on the
	// network path.
	requireTLS, err := strconv.ParseBool(valueOr(lookup, "SMTP_REQUIRE_TLS", "true"))
	if err != nil {
		problems = append(problems, errors.New("SMTP_REQUIRE_TLS must be true or false"))
	}

	sender, err := netmail.ParseAddress(valueOr(lookup, "SMTP_SENDER", ""))
	if err != nil {
		problems = append(problems, fmt.Errorf("SMTP_SENDER must be an email address, such as \"Baseveo <no-reply@example.com>\": %w", err))
	}

	queueLimit, err := integerBetween(lookup, "EMAIL_QUEUE_LIMIT", defaultEmailQueueLimit, 1, maximumEmailQueueLimit)
	if err != nil {
		problems = append(problems, err)
	}
	concurrency, err := integerBetween(lookup, "EMAIL_CONCURRENCY", defaultEmailConcurrency, 1, maximumEmailConcurrency)
	if err != nil {
		problems = append(problems, err)
	}

	if len(problems) > 0 {
		return nil, problems
	}
	return &EmailConfig{
		QueueLimit:  queueLimit,
		Concurrency: concurrency,
		SMTP: mail.SMTPSettings{
			Host:       host,
			Port:       port,
			Username:   valueOr(lookup, "SMTP_USERNAME", ""),
			Password:   valueOr(lookup, "SMTP_PASSWORD", ""),
			RequireTLS: requireTLS,
			Sender:     sender,
		},
		ConfirmationRequired: confirmationRequired,
		Templates:            templates,
	}, nil
}

func valueOr(lookup func(string) (string, bool), name, fallback string) string {
	if value, found := lookup(name); found && value != "" {
		return value
	}
	return fallback
}

func integerBetween(lookup func(string) (string, bool), name string, fallback, lowest, highest int) (int, error) {
	number, err := strconv.Atoi(valueOr(lookup, name, strconv.Itoa(fallback)))
	if err != nil || number < lowest || number > highest {
		return 0, fmt.Errorf("%s must be a number from %d to %d", name, lowest, highest)
	}
	return number, nil
}

func durationOr(lookup func(string) (string, bool), name string, fallback time.Duration) (time.Duration, error) {
	value := valueOr(lookup, name, "")
	if value == "" {
		return fallback, nil
	}
	duration, err := time.ParseDuration(value)
	if err != nil {
		return 0, fmt.Errorf("%s: %w", name, err)
	}
	if duration <= 0 {
		return 0, fmt.Errorf("%s must be positive", name)
	}
	return duration, nil
}

// retention reads a duration that is either 0, to keep rows forever, or at least minimum.
func retention(lookup func(string) (string, bool), name string, fallback, minimum time.Duration) (time.Duration, error) {
	value := valueOr(lookup, name, "")
	if value == "" {
		return fallback, nil
	}
	duration, err := time.ParseDuration(value)
	if err != nil || (duration != 0 && duration < minimum) {
		return 0, fmt.Errorf("%s must be 0, to keep the accounts, or a duration of at least %s", name, minimum)
	}
	return duration, nil
}

// mfaKeyEntry is one ID:key of MFA_ENCRYPTION_KEYS. The key is never put in a message.
var mfaKeyEntry = regexp.MustCompile(`^([^:\s]+):(\S+)$`)

// mfaKeyring reads MFA_ENCRYPTION_KEY (the legacy key, from before key IDs), MFA_ENCRYPTION_KEYS
// or the file MFA_ENCRYPTION_KEYS_FILE (ID:key entries separated by commas or new lines, for a
// secrets manager) and MFA_ENCRYPTION_KEY_ID, the key that encrypts. It returns nil without any
// key. Its messages name settings and key IDs, never key material.
func mfaKeyring(lookup func(string) (string, bool), readFile func(string) ([]byte, error)) (*encryption.Keyring, []error) {
	keys := map[string]*encryption.Key{}
	var problems []error
	if encoded := valueOr(lookup, "MFA_ENCRYPTION_KEY", ""); encoded != "" {
		key, err := encryption.ParseKey(encoded)
		if err != nil {
			problems = append(problems, fmt.Errorf("MFA_ENCRYPTION_KEY: %w (generate one with: auth generate-mfa-key)", err))
		} else {
			keys[encryption.LegacyKeyID] = key
		}
	}
	listed := valueOr(lookup, "MFA_ENCRYPTION_KEYS", "")
	if path := valueOr(lookup, "MFA_ENCRYPTION_KEYS_FILE", ""); path != "" {
		if listed != "" {
			return nil, append(problems, errors.New("set MFA_ENCRYPTION_KEYS or MFA_ENCRYPTION_KEYS_FILE, not both"))
		}
		content, err := readFile(path)
		if err != nil {
			// The path, not the error: an error could quote what the file holds.
			return nil, append(problems, fmt.Errorf("MFA_ENCRYPTION_KEYS_FILE: read %s: %w", path, errorKind(err)))
		}
		listed = string(content)
	}
	entries := strings.FieldsFunc(listed, func(character rune) bool { return character == ',' || character == '\n' || character == '\r' })
	for index, entry := range entries {
		match := mfaKeyEntry.FindStringSubmatch(strings.TrimSpace(entry))
		if match == nil {
			problems = append(problems, fmt.Errorf("MFA_ENCRYPTION_KEYS: entry %d is not ID:key", index+1))
			continue
		}
		id := match[1]
		if _, found := keys[id]; found {
			if id == encryption.LegacyKeyID && valueOr(lookup, "MFA_ENCRYPTION_KEY", "") != "" {
				problems = append(problems, errors.New("MFA_ENCRYPTION_KEYS: legacy is MFA_ENCRYPTION_KEY, give it only once"))
			} else {
				problems = append(problems, fmt.Errorf("MFA_ENCRYPTION_KEYS: %s is listed twice", id))
			}
			continue
		}
		key, err := encryption.ParseKey(match[2])
		if err != nil {
			problems = append(problems, fmt.Errorf("MFA_ENCRYPTION_KEYS: key %s: %w (generate one with: auth generate-mfa-key)", id, err))
			continue
		}
		keys[id] = key
	}
	writerID := valueOr(lookup, "MFA_ENCRYPTION_KEY_ID", "")
	if len(problems) > 0 {
		return nil, problems
	}
	if len(keys) == 0 {
		if writerID != "" {
			return nil, []error{errors.New("MFA_ENCRYPTION_KEY_ID is set but no MFA key is: set MFA_ENCRYPTION_KEY or MFA_ENCRYPTION_KEYS")}
		}
		return nil, nil
	}
	ids := slices.Sorted(maps.Keys(keys))
	if writerID == "" {
		if len(keys) > 1 {
			return nil, []error{fmt.Errorf("MFA_ENCRYPTION_KEY_ID must name the key that encrypts: one of %s", strings.Join(ids, ", "))}
		}
		writerID = ids[0]
	}
	keyring, err := encryption.NewKeyring(keys, writerID)
	if errors.Is(err, encryption.ErrUnknownKey) {
		return nil, []error{fmt.Errorf("MFA_ENCRYPTION_KEY_ID: %w", err)}
	}
	if err != nil {
		return nil, []error{fmt.Errorf("MFA_ENCRYPTION_KEYS: %w", err)}
	}
	return keyring, nil
}

// errorKind keeps the kind of a file error (missing, forbidden) without the text of the error.
func errorKind(err error) error {
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return fs.ErrNotExist
	case errors.Is(err, fs.ErrPermission):
		return fs.ErrPermission
	default:
		return errors.New("cannot read the file")
	}
}
