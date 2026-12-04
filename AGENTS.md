# baseforge-auth

Service Go d'authentification de Baseforge : inscription, connexion par mot de passe, sessions, JWT. API et configuration dans `README.md`.

## Commandes

- `make test` : tests unitaires (`go test -race ./...`), sans base de données
- `make test-integration` : tests du store sur un vrai Postgres ; demande `BASEFORGE_AUTH_TEST_DATABASE_URL` vers une base jetable (le schéma `auth` est supprimé)
- `make lint` : golangci-lint v2, fichiers `integration` compris
- `make check` : lint, tests unitaires et compilation, à lancer avant de rendre une modification

## Structure

- `internal/account` : cas d'usage (`service.go`), règles email et mot de passe (`rules.go`), API HTTP (`handler.go`), interface `Store`
- `internal/password` : hachage Argon2id au format PHC
- `internal/accesstoken` : émission et vérification des JWT HS256
- `internal/postgres` : implémentation de `account.Store`, migrations SQL embarquées dans `migrations/`, appliquées au démarrage
- `internal/config` : variables d'environnement

## Conventions

- Imports groupés stdlib, externes, puis `github.com/marcforlacroix`.
- Tests unitaires table-driven avec testify, Arrange-Act-Assert ; horloge et aléa injectés (`Dependencies.Now`, `Dependencies.Random`). Le faux store de `internal/account/fixtures_test.go` doit garder la même sémantique que le store Postgres.
- Une nouvelle migration est un nouveau fichier `NNNN_nom.sql` ; ne jamais modifier une migration déjà livrée.
- Les mêmes erreurs pour email inconnu et mot de passe faux : ne pas révéler quels comptes existent à la connexion.
