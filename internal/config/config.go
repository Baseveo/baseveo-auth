// Package config reads the auth service settings from environment variables.
package config

import (
	"errors"
	"fmt"
	netmail "net/mail"
	"net/url"
	"strconv"
	"time"

	"github.com/baseveo/baseveo-auth/internal/mail"
	"github.com/baseveo/baseveo-go/gatewayauth"
)

// minimumSecretBytes matches the HS256 output size: a shorter secret weakens the signature.
const minimumSecretBytes = 32

// Config holds the auth service settings.
type Config struct {
	Port        string
	DatabaseURL string
	JWTSecret   []byte
	// GatewaySecret is what the gateway sends to show that a request comes from it.
	GatewaySecret        string
	JWTIssuer            string
	AccessTokenLifetime  time.Duration
	RefreshTokenLifetime time.Duration
	// Email is nil when SMTP_HOST is not set: the features that send email are then off.
	Email *EmailConfig
}

// EmailConfig holds the settings of the features that send email.
type EmailConfig struct {
	SMTP mail.SMTPSettings
	// SiteURL is the application page that email links open.
	SiteURL              *url.URL
	ConfirmationRequired bool
}

// Load reads the settings through lookup (os.LookupEnv in production) and reports every
// problem at once, so a misconfigured deployment is fixed in one pass.
func Load(lookup func(string) (string, bool)) (Config, error) {
	var problems []error

	databaseURL := valueOr(lookup, "DATABASE_URL", "")
	if databaseURL == "" {
		problems = append(problems, errors.New("DATABASE_URL is required"))
	}

	secret := valueOr(lookup, "JWT_SECRET", "")
	if len(secret) < minimumSecretBytes {
		problems = append(problems, fmt.Errorf("JWT_SECRET must be at least %d bytes", minimumSecretBytes))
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

	email, emailProblems := loadEmail(lookup)
	problems = append(problems, emailProblems...)

	if len(problems) > 0 {
		return Config{}, errors.Join(problems...)
	}

	return Config{
		Port:                 valueOr(lookup, "PORT", "8001"),
		DatabaseURL:          databaseURL,
		JWTSecret:            []byte(secret),
		GatewaySecret:        gatewaySecret,
		JWTIssuer:            valueOr(lookup, "JWT_ISSUER", "baseveo-auth"),
		AccessTokenLifetime:  accessTokenLifetime,
		RefreshTokenLifetime: refreshTokenLifetime,
		Email:                email,
	}, nil
}

func loadEmail(lookup func(string) (string, bool)) (*EmailConfig, []error) {
	var problems []error
	confirmationRequired, err := strconv.ParseBool(valueOr(lookup, "EMAIL_CONFIRMATION_REQUIRED", "false"))
	if err != nil {
		problems = append(problems, errors.New("EMAIL_CONFIRMATION_REQUIRED must be true or false"))
	}

	host := valueOr(lookup, "SMTP_HOST", "")
	if host == "" {
		if confirmationRequired {
			problems = append(problems, errors.New("EMAIL_CONFIRMATION_REQUIRED needs SMTP_HOST, to send the confirmation links"))
		}
		return nil, problems
	}

	port := valueOr(lookup, "SMTP_PORT", "587")
	if number, err := strconv.Atoi(port); err != nil || number < 1 || number > 65535 {
		problems = append(problems, errors.New("SMTP_PORT must be a port number"))
	}

	sender, err := netmail.ParseAddress(valueOr(lookup, "SMTP_SENDER", ""))
	if err != nil {
		problems = append(problems, fmt.Errorf("SMTP_SENDER must be an email address, such as \"Baseveo <no-reply@example.com>\": %w", err))
	}

	siteURL, err := url.Parse(valueOr(lookup, "SITE_URL", ""))
	if err != nil || (siteURL.Scheme != "https" && siteURL.Scheme != "http") || siteURL.Host == "" {
		problems = append(problems, errors.New("SITE_URL must be an absolute http or https URL when SMTP_HOST is set: email links open it"))
	}

	if len(problems) > 0 {
		return nil, problems
	}
	return &EmailConfig{
		SMTP: mail.SMTPSettings{
			Host:     host,
			Port:     port,
			Username: valueOr(lookup, "SMTP_USERNAME", ""),
			Password: valueOr(lookup, "SMTP_PASSWORD", ""),
			Sender:   sender,
		},
		SiteURL:              siteURL,
		ConfirmationRequired: confirmationRequired,
	}, nil
}

func valueOr(lookup func(string) (string, bool), name, fallback string) string {
	if value, found := lookup(name); found && value != "" {
		return value
	}
	return fallback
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
