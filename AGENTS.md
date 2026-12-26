# baseveo-auth

Baseveo's Go authentication service: sign-up, password sign-in, sessions, JWT. API and configuration in `README.md`.

## Commands

- `make test`: unit tests (`go test -race ./...`), without a database
- `make test-integration`: store tests on a real Postgres; requires `BASEVEO_AUTH_TEST_DATABASE_URL` pointing to a throwaway database (the `auth` schema is dropped)
- `make lint`: golangci-lint v2, `integration` files included
- `make check`: lint, unit tests and build, to run before handing in a change
- End-to-end (`.github/workflows/e2e.yml`): pull requests and manual runs use the shared source stack workflow pinned in this repository.
- CI (`.github/workflows/check.yml`, on every push to `main` and every pull request): lint, `make test build`, then `make test-integration` on a throwaway Postgres 18
- DCO (`.github/workflows/dco.yml`, on every pull request): fails if a commit is not signed off by its own author; rules in `CONTRIBUTING.md` of `Baseveo/.github`
- Security (`.github/workflows/security.yml`, on every push to `main`, every pull request and every Monday): govulncheck, gitleaks on the whole history and zizmor on the workflows, through the workflow shared in `Baseveo/.github` and pinned to one of its commits; false positives of gitleaks go in `.gitleaksignore`
- Release (`.github/workflows/release.yml`, on every `v*.*.*` tag): amd64 and arm64 image pushed to `ghcr.io/baseveo/baseveo-auth`

## Structure

- `internal/account`: use cases (`service.go`), email and password rules (`rules.go`), precise errors (`reasons.go`), HTTP API (`handler.go`, and `admin.go` for `/admin/users`, restricted to `service_role`), sessions of server-rendered applications (`application_sessions.go` and its handler, contract in `ssr-sessions.md` of `baseveo-docs`), `Store` interface
- `internal/emailtemplate`: subject and content of the emails, built-in templates in `defaults/`, replaced file by file by those of `EMAIL_TEMPLATES_DIR`; checked at startup
- `internal/mail`: one SMTP attempt for a plain-text or text and HTML email; `DeliveryError` tells a transient, permanent or uncertain failure, and its text never quotes the server, which repeats addresses
- `internal/mailqueue`: emails waiting in `auth.email_deliveries`: admission, bounded attempts, retries, shutdown; the SQL is in `internal/postgres/email_deliveries.go`. A request that may send an email calls `admitEmail` before it looks an account up
- `internal/password`: Argon2id hashing in PHC format
- `internal/totp`: one-time passwords of authenticator apps (RFC 6238) and their QR code
- `internal/encryption`: sealing small secrets, such as TOTP secrets, with a key kept outside the database
- `internal/mfakeys`: rotation of `MFA_ENCRYPTION_KEY`: the keys still needed, checked at startup, and resealing the TOTP secrets
- `internal/accesstoken`: issuing and verifying access tokens with a hybrid ML-DSA-65 + Ed25519 signature (baseveo-go's `accesstoken` package), JWKS and the `generate-signing-key` subcommand
- `internal/oauth`: OAuth providers: Google and GitHub, and generic OpenID Connect providers configured by their issuer (`oidc.go`: discovery, ID token checks; `jwk.go`: provider keys), on which Apple (`apple.go`) and Microsoft (`microsoft.go`) are built through `oidcQuirks`
- `internal/postgres`: `account.Store` implementation, SQL migrations embedded in `migrations/`, applied at startup
- `internal/cleanup`: hourly deletion of expired tokens, ended sessions and never-confirmed accounts; the SQL is in `internal/postgres/cleanup.go`
- `internal/health`: `GET /healthz`, with the version the service was built as; `GET /readyz` comes from baseveo-go's `readiness`
- `internal/config`: environment variables

## Conventions

- Imports grouped as stdlib, external, then `github.com/baseveo`.
- Table-driven unit tests with testify, Arrange-Act-Assert; injected clock and randomness (`Dependencies.Now`, `Dependencies.Random`). The fake store in `internal/account/fixtures_test.go` must keep the same semantics as the Postgres store.
- A new migration is a new `NNNN_name.sql` file; never change a migration that has already shipped.
- The migration runner (`migrate`) and the closest accepted value to a mistyped one (`suggest`) come from `github.com/baseveo/baseveo-go`, vendored in `vendor/`: after a new baseveo-go tag, `go get github.com/baseveo/baseveo-go@<tag> && go mod tidy && go mod vendor`.
- Every route except `GET /healthz` and `GET /readyz` registers on the `api` mux, wrapped by `gatewayauth` (baseveo-go): nothing else on the root mux, otherwise the route accepts identity headers from anyone.
- The same errors for an unknown email and a wrong password: do not reveal which accounts exist at sign-in.
- A precise error reason (`reason`) only when it reveals nothing about other accounts: never for an address and a six-digit code (`ErrWrongCode`), nor for an unknown email and a wrong password (`invalid_credentials`). The one exception is `too_many_code_attempts`, which only a caller who already knows the address and sends codes for it can see.
