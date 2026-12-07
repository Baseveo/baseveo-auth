# baseveo-auth

Service Go d'authentification de Baseveo : inscription, connexion par mot de passe, sessions, JWT. API et configuration dans `README.md`.

## Commandes

- `make test` : tests unitaires (`go test -race ./...`), sans base de données
- `make test-integration` : tests du store sur un vrai Postgres ; demande `BASEVEO_AUTH_TEST_DATABASE_URL` vers une base jetable (le schéma `auth` est supprimé)
- `make lint` : golangci-lint v2, fichiers `integration` compris
- `make check` : lint, tests unitaires et compilation, à lancer avant de rendre une modification
- CI (`.github/workflows/check.yml`, à chaque push sur `main` et pull request) : lint, `make test build`, puis `make test-integration` sur un Postgres 18 jetable
- Release (`.github/workflows/release.yml`, à chaque tag `v*.*.*`) : image amd64 et arm64 poussée sur `ghcr.io/baseveo/baseveo-auth`, voir `baseveo-docs/releasing.md`

## Structure

- `internal/account` : cas d'usage (`service.go`), règles email et mot de passe (`rules.go`), erreurs précises (`reasons.go`), API HTTP (`handler.go`, et `admin.go` pour `/admin/users`, réservé à `service_role`), interface `Store`
- `internal/suggest` : valeur acceptée la plus proche d'une valeur mal tapée, pour les suggestions des erreurs (copie de celui de baseveo-rest ; à extraire dans baseveo-go au troisième service qui en a besoin)
- `internal/password` : hachage Argon2id au format PHC
- `internal/accesstoken` : émission et vérification des access tokens à signature hybride ML-DSA-65 + Ed25519 (paquet `accesstoken` de baseveo-go), JWKS et sous-commande `generate-signing-key`
- `internal/postgres` : implémentation de `account.Store`, migrations SQL embarquées dans `migrations/`, appliquées au démarrage
- `internal/config` : variables d'environnement

## Conventions

- Imports groupés stdlib, externes, puis `github.com/baseveo`.
- Tests unitaires table-driven avec testify, Arrange-Act-Assert ; horloge et aléa injectés (`Dependencies.Now`, `Dependencies.Random`). Le faux store de `internal/account/fixtures_test.go` doit garder la même sémantique que le store Postgres.
- Une nouvelle migration est un nouveau fichier `NNNN_nom.sql` ; ne jamais modifier une migration déjà livrée.
- Le lanceur de migrations vient de `github.com/baseveo/baseveo-go/migrate`, vendorisé dans `vendor/` : après un nouveau tag de baseveo-go, `go get github.com/baseveo/baseveo-go@<tag> && go mod tidy && go mod vendor`.
- Toutes les routes sauf `GET /healthz` s'enregistrent sur le mux `api`, enveloppé par `gatewayauth` (baseveo-go) : rien d'autre sur le mux racine, sinon la route accepte des en-têtes d'identité de n'importe qui.
- Les mêmes erreurs pour email inconnu et mot de passe faux : ne pas révéler quels comptes existent à la connexion.
- Une raison d'erreur précise (`reason`, décision 0016) seulement quand elle ne révèle rien sur les autres comptes : jamais pour une adresse et un code à six chiffres (`ErrWrongCode`), ni pour email inconnu et mot de passe faux (`invalid_credentials`).
