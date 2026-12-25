// Command auth runs the Baseveo auth service.
package main

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/baseveo/baseveo-auth/internal/accesstoken"
	"github.com/baseveo/baseveo-auth/internal/account"
	"github.com/baseveo/baseveo-auth/internal/cleanup"
	"github.com/baseveo/baseveo-auth/internal/config"
	"github.com/baseveo/baseveo-auth/internal/encryption"
	"github.com/baseveo/baseveo-auth/internal/health"
	"github.com/baseveo/baseveo-auth/internal/mail"
	"github.com/baseveo/baseveo-auth/internal/mailqueue"
	"github.com/baseveo/baseveo-auth/internal/mfakeys"
	"github.com/baseveo/baseveo-auth/internal/oauth"
	"github.com/baseveo/baseveo-auth/internal/password"
	"github.com/baseveo/baseveo-auth/internal/postgres"
	"github.com/baseveo/baseveo-go/gatewayauth"
	"github.com/baseveo/baseveo-go/readiness"
	"github.com/baseveo/baseveo-go/requestid"
)

// version is set at build time (-ldflags "-X main.version=v1.2.3") by the release image, and
// reported by /healthz and /readyz.
var version = "dev"

const (
	readHeaderTimeout = 5 * time.Second
	shutdownTimeout   = 10 * time.Second
	// emailDrain is how long the emails being sent may take to finish once the service stops. It
	// leaves time to record what became of them within the 10 seconds Docker gives by default.
	emailDrain = 5 * time.Second
	// oauthTimeout bounds each call to an OAuth provider, while the user's browser waits.
	oauthTimeout = 10 * time.Second
	// maximumConcurrentHashes caps password hashing at 4 × 64 MiB = 256 MiB.
	maximumConcurrentHashes = 4
)

func main() {
	// Every log line written with a request's context carries the gateway's request ID. The
	// default handler cannot be wrapped: it writes through the log package, which SetDefault
	// sends back to slog.
	slog.SetDefault(slog.New(requestid.LogHandler(slog.NewTextHandler(os.Stderr, nil))))
	// "auth generate-signing-key" prints a new JWT_SIGNING_KEY and its JWT_PUBLIC_KEYS: OpenSSL
	// cannot produce hybrid Ed25519 + ML-DSA-65 keys.
	if len(os.Args) == 2 && os.Args[1] == "generate-signing-key" {
		if err := accesstoken.WriteNewKey(os.Stdout, rand.Reader); err != nil {
			slog.Error("generate signing key", "error", err)
			os.Exit(1)
		}
		return
	}
	// "auth generate-mfa-key" prints a new MFA_ENCRYPTION_KEY.
	if len(os.Args) == 2 && os.Args[1] == "generate-mfa-key" {
		key, err := encryption.GenerateKey(rand.Reader)
		if err != nil {
			slog.Error("generate MFA key", "error", err)
			os.Exit(1)
		}
		if _, err := fmt.Println(key); err != nil {
			slog.Error("print MFA key", "error", err)
			os.Exit(1)
		}
		return
	}
	// "auth mfa-keys status|rotate" checks and rotates the MFA keys, see runMFAKeys.
	if len(os.Args) >= 2 && os.Args[1] == "mfa-keys" {
		if err := runMFAKeys(os.Args[2:]); err != nil {
			slog.Error("mfa-keys", "error", err)
			os.Exit(1)
		}
		return
	}
	// "auth emails status" counts the emails waiting and what became of the others.
	if len(os.Args) >= 2 && os.Args[1] == "emails" {
		if err := runEmails(os.Args[2:]); err != nil {
			slog.Error("emails", "error", err)
			os.Exit(1)
		}
		return
	}
	// "auth healthcheck" tells whether the service running in the same container is ready: the
	// image holds no other program to ask it.
	if len(os.Args) == 2 && os.Args[1] == "healthcheck" {
		if err := readiness.Probe(context.Background(), config.Port(os.LookupEnv)); err != nil {
			slog.Error("healthcheck", "error", err)
			os.Exit(1)
		}
		return
	}
	if err := run(); err != nil {
		slog.Error("service stopped", "error", err)
		os.Exit(1)
	}
}

func run() error {
	settings, err := config.Load(os.LookupEnv)
	if err != nil {
		return fmt.Errorf("load configuration: %w", err)
	}

	signalContext, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	pool, err := pgxpool.New(signalContext, settings.DatabaseURL)
	if err != nil {
		return fmt.Errorf("create database pool: %w", err)
	}
	defer pool.Close()
	if err := pool.Ping(signalContext); err != nil {
		return fmt.Errorf("reach database: %w", err)
	}
	if err := postgres.Migrate(signalContext, pool); err != nil {
		return fmt.Errorf("migrate database: %w", err)
	}

	accessTokens, err := accesstoken.NewIssuer(settings.SigningKey, settings.OtherPublicKeys, settings.JWTIssuer, settings.AccessTokenLifetime, time.Now)
	if err != nil {
		return fmt.Errorf("create access token issuer: %w", err)
	}
	store := postgres.NewStore(pool)
	dependencies := account.Dependencies{
		Store:                        store,
		PasswordHasher:               password.NewHasher(password.RecommendedParameters, rand.Reader, maximumConcurrentHashes),
		AccessTokens:                 accessTokens,
		RefreshTokenLifetime:         settings.RefreshTokenLifetime,
		ApplicationSessionInactivity: settings.SSRSessionInactivity,
		ApplicationSessionLifetime:   settings.SSRSessionLifetime,
		Now:                          time.Now,
		Random:                       rand.Reader,
		AnonymousSignInEnabled:       settings.AnonymousSignInEnabled,
		SignUpDisabled:               !settings.SignUpEnabled,
		PasswordMinLength:            settings.PasswordMinLength,
		SecureEmailChangeDisabled:    !settings.SecureEmailChangeEnabled,
	}
	// Assigned only when set: a nil *encryption.Keyring inside the interface would not compare to nil.
	if settings.MFAKeys != nil {
		// Without a key that factors still need, their users could not finish signing in.
		if err := mfakeys.Check(signalContext, store, settings.MFAKeys); err != nil {
			return err
		}
		dependencies.FactorKey = settings.MFAKeys
		slog.Info("MFA keys loaded", "writing_key", settings.MFAKeys.WriterID(), "keys", settings.MFAKeys.IDs())
	} else {
		slog.Warn("MFA_ENCRYPTION_KEY is not set: second factors are off")
	}
	if settings.Email != nil {
		emails := mailqueue.New(mailqueue.Settings{
			Store:       store,
			Sender:      mail.NewSMTPSender(settings.Email.SMTP, time.Now, rand.Reader),
			Key:         settings.Email.QueueKey,
			Concurrency: settings.Email.Concurrency,
			Limit:       settings.Email.QueueLimit,
			Now:         time.Now,
			Random:      rand.Reader,
		})
		emailContext, stopEmails := context.WithCancel(signalContext)
		emailsDone := make(chan struct{})
		go func() {
			defer close(emailsDone)
			emails.Run(emailContext, emailDrain)
		}()
		// The pool closes only once every outcome is recorded.
		defer func() {
			stopEmails()
			<-emailsDone
		}()
		dependencies.Mailer = emails
		dependencies.EmailConfirmationRequired = settings.Email.ConfirmationRequired
		if !settings.Email.SMTP.RequireTLS && !mail.IsLocalHost(settings.Email.SMTP.Host) {
			slog.Warn("SMTP_REQUIRE_TLS is false for a remote SMTP_HOST: emails, with the links and codes that open sessions, can go out in clear", "host", settings.Email.SMTP.Host)
		}
		if !settings.Email.ConfirmationRequired {
			slog.Warn("EMAIL_CONFIRMATION_REQUIRED is false: sign-up tells whether an address already has an account")
		}
		dependencies.EmailTemplates = settings.Email.Templates
	} else {
		slog.Warn("SMTP_HOST is not set: email confirmation, password recovery and magic links are off, and sign-up tells whether an address already has an account")
	}
	dependencies.SiteURL = settings.SiteURL
	dependencies.AdditionalRedirectURLs = settings.AdditionalRedirectURLs
	if settings.OAuth != nil {
		dependencies.PublicURL = settings.OAuth.PublicURL
		dependencies.OAuthProviders = oauthProviders(settings.OAuth)
	}
	service, err := account.NewService(dependencies)
	if err != nil {
		return fmt.Errorf("create account service: %w", err)
	}

	guard, err := gatewayauth.New(settings.GatewaySecret)
	if err != nil {
		return fmt.Errorf("create gateway guard: %w", err)
	}

	// Health checks stay outside the guard: they carry no identity and reveal nothing but the
	// version.
	router := http.NewServeMux()
	router.Handle("GET /healthz", health.NewHandler("auth", version))
	router.Handle("GET "+readiness.Path, readiness.NewHandler("auth", version, slog.Default(), readiness.Check{Name: "database", Run: pool.Ping}))
	api := http.NewServeMux()
	account.NewHandler(service, accessTokens).Register(api)
	api.Handle("GET /.well-known/jwks.json", accesstoken.JWKSHandler(accessTokens))
	router.Handle("/", guard.Wrap(account.WithJSONErrors(api)))

	address := ":" + settings.Port
	server := &http.Server{
		Addr:              address,
		Handler:           requestid.Middleware(router),
		ReadHeaderTimeout: readHeaderTimeout,
	}

	// Expired tokens, ended sessions and never-confirmed accounts are deleted at startup, then
	// every hour. The pool closes only once the cleanup has returned.
	cleaner := cleanup.Cleaner{Store: store, Now: time.Now, UnconfirmedUserRetention: settings.UnconfirmedUserRetention}
	cleanupContext, stopCleanup := context.WithCancel(signalContext)
	cleanupDone := make(chan struct{})
	go func() {
		defer close(cleanupDone)
		cleaner.Run(cleanupContext, cleanup.Interval)
	}()
	defer func() {
		stopCleanup()
		<-cleanupDone
	}()

	serverErrors := make(chan error, 1)
	go func() {
		slog.Info("listening", "address", address)
		serverErrors <- server.ListenAndServe()
	}()

	select {
	case err := <-serverErrors:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	case <-signalContext.Done():
	}

	// A fresh context: the signal context is already cancelled at this point.
	shutdownContext, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
	defer cancel()
	return server.Shutdown(shutdownContext)
}

// oauthProviders builds the configured OAuth providers, which share one HTTP client.
func oauthProviders(settings *config.OAuthConfig) map[string]account.OAuthProvider {
	client := oauth.NewHTTPClient(oauthTimeout)
	providers := map[string]account.OAuthProvider{}
	if google, found := settings.Providers["google"]; found {
		providers["google"] = oauth.NewGoogle(google, oauth.GoogleEndpoints, client)
	}
	if github, found := settings.Providers["github"]; found {
		providers["github"] = oauth.NewGitHub(github, oauth.GitHubEndpoints, client)
	}
	if microsoft, found := settings.Providers["microsoft"]; found {
		providers["microsoft"] = oauth.NewMicrosoft(oauth.MicrosoftSettings{Credentials: microsoft, Tenant: settings.MicrosoftTenant}, client, time.Now)
	}
	if settings.Apple != nil {
		providers["apple"] = oauth.NewApple(*settings.Apple, client, time.Now)
	}
	for _, oidc := range settings.OIDCProviders {
		providers[oidc.Name] = oauth.NewOIDC(oidc, client, time.Now)
	}
	return providers
}
