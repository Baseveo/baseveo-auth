# baseveo-auth

Authentification de Baseveo : inscription et connexion par email et mot de passe, connexion sans mot de passe par lien ou code reçu par email, connexion avec Google ou GitHub (OAuth), confirmation d'adresse et réinitialisation du mot de passe par email, sessions, émission et rafraîchissement des JWT, administration des utilisateurs.

Fait partie de Baseveo, une plateforme backend-as-a-service open source. Vue d'ensemble des services : `baseveo-docs/architecture.md`. Choix de sécurité : `baseveo-docs/decisions/0002-jetons-et-mots-de-passe.md` `0012-emails-confirmation-et-reinitialisation.md`, `0013-magic-links-et-codes.md` et `0014-oauth.md`.

## API

Les routes n'ont pas de préfixe : le gateway publie le service sous `/auth/v1` et retire ce préfixe avant de transmettre.

| Méthode et route | Corps | Réponse |
| --- | --- | --- |
| `POST /signup` | `{"email", "password"}` | 201 et une session ; 202 `{"confirmation_sent": true}` si la confirmation est obligatoire |
| `POST /token?grant_type=password` | `{"email", "password"}` | 200 et une session |
| `POST /token?grant_type=refresh_token` | `{"refresh_token"}` | 200 et une nouvelle session |
| `POST /token?grant_type=pkce` | `{"auth_code", "code_verifier"}` | 200 et une session, après une connexion OAuth |
| `GET /user` | en-tête `Authorization: Bearer <access_token>` | 200 et l'utilisateur |
| `PUT /user` | en-tête `Authorization: Bearer <access_token>`, `{"password"}` | 200 et l'utilisateur ; ses autres sessions sont révoquées |
| `POST /logout` | en-tête `Authorization: Bearer <access_token>` | 204 |
| `POST /verify` | `{"type", "token"}` ou `{"type", "email", "code"}` ; `type` vaut `signup`, `recovery` ou `magiclink` | 200 et une session |
| `POST /resend` | `{"email"}` | 202, qu'un email parte ou non |
| `POST /recover` | `{"email"}` | 202, qu'un email parte ou non |
| `POST /otp` | `{"email", "create_user"}` ; `create_user` vaut `true` par défaut | 202, qu'un email parte ou non |
| `GET /authorize?provider&redirect_to&code_challenge&code_challenge_method=S256` | ouvert par le navigateur, sans clé API | 302 vers le fournisseur |
| `GET /callback` | ouvert par le fournisseur, sans clé API | 302 vers `redirect_to?code=…` ou `redirect_to?error=…` |
| `GET /admin/users?page=1&per_page=50&email=` | clé `service_role` | 200 et `{"users", "total"}` |
| `POST /admin/users` | clé `service_role`, `{"email", "password"}` | 201 et l'utilisateur, sans session |
| `DELETE /admin/users/{id}` | clé `service_role` | 204 |
| `GET /.well-known/jwks.json` | | 200 et `{"keys"}`, les clés publiques acceptées ; cache public de 5 minutes |
| `GET /healthz` | | 200 |

Les routes `/admin` servent au Studio et au code serveur. Elles n'acceptent que le rôle `service_role`, lu dans l'en-tête `X-Baseveo-Role` posé par le gateway : 401 `missing_identity` sans cet en-tête, 403 `forbidden` pour `anon` ou un utilisateur connecté. La liste va du plus récent au plus ancien ; `email` filtre sur une partie de l'adresse, sans tenir compte de la casse ; `per_page` vaut au plus 1000. Créer un utilisateur applique les mêmes règles que l'inscription. Supprimer un utilisateur supprime ses sessions : ses refresh tokens ne marchent plus, mais ses access tokens restent valides jusqu'à leur expiration.

Les access tokens sont signés deux fois, en ML-DSA-65 et en Ed25519, et ne sont valides que si les deux signatures le sont (décision 0015) : `alg` vaut `baseveo-ML-DSA-65-Ed25519` et `kid` nomme la clé. Un jeton pèse environ 5 Ko. Les tiers peuvent vérifier les jetons avec le paquet `accesstoken` de `baseveo-go` et les clés du JWKS, publiées sous le type `AKP` (clé ML-DSA-65 puis Ed25519 dans `pub`).

Une session vaut `{"access_token", "token_type": "bearer", "expires_in", "expires_at", "refresh_token", "user"}`, et un utilisateur `{"id", "email", "created_at", "email_confirmed_at"}` (`null` tant que l'adresse n'est pas confirmée). 

### Erreurs

Format de la décision 0016 : `{"error", "message"}`, plus des champs facultatifs qui n'apparaissent que s'ils ont une valeur : `reason` (cas précis), `parameter` (champ du corps ou paramètre d'URL en cause, ou `body`), `position` (caractère du corps JSON où la lecture a échoué, à partir de 1), `expected` (valeurs acceptées) et `suggestion` (valeur acceptée la plus proche).

| `error` | `reason` |
| --- | --- |
| `invalid_request` | `invalid_json`, `unknown_field`, `invalid_field_type`, `body_too_large` (statut 413, au-delà de 1 Mio), `unknown_link_type`, `invalid_field_combination`, `invalid_code_challenge`, `invalid_integer` |
| `invalid_grant` | `invalid_credentials` (email inconnu ou mot de passe faux, sans distinction), `unknown_refresh_token`, `refresh_token_expired`, `refresh_token_reused` (la session est alors fermée), `session_revoked`, `invalid_auth_code`, `code_verifier_mismatch` |
| `invalid_link` | `unknown_link` (lien inconnu ou remplacé par un email plus récent), `link_used`, `link_expired`, `invalid_code` (code faux, expiré ou épuisé, ou adresse inconnue, sans distinction) |
| `weak_password` | `password_too_short` (moins de 15 caractères), `password_too_long` (plus de 256 octets), `password_too_common` (dans la liste embarquée des mots de passe fuités), `password_contains_email` (contient l'adresse, ou la partie avant `@` dès 4 caractères) |
| `invalid_token` | `missing_token`, `invalid_token`, `token_expired` (renouveler la session), `user_not_found` (compte supprimé depuis) |
| `not_found` | `unknown_route` |

Les règles de mot de passe suivent NIST SP 800-63B : longueur d'abord, pas de règle de composition. La liste des mots de passe courants est embarquée (`internal/password/common_passwords.txt`, environ 11 000 entrées) : aucun mot de passe, ni morceau de son empreinte, ne sort du service. Elle vient de la liste « 1 million » de SecLists (licence MIT, voir `common_passwords.LICENSE`), réduite aux entrées de 15 caractères ou plus, en minuscules ; la comparaison ignore la casse.

Autres valeurs de `error`, sans `reason` : `invalid_email`, `email_taken`, `unsupported_grant_type`, `unsupported_provider`, `invalid_redirect`, `invalid_state`, `email_not_confirmed`, `email_disabled`, `method_not_allowed` (avec l'en-tête `Allow`), `missing_identity`, `forbidden`, `user_not_found` et `internal_error`.

Une raison n'est précise que si elle ne révèle rien sur les autres comptes : un lien, un refresh token ou un code d'autorisation sont des secrets aléatoires que seul leur détenteur peut présenter, alors qu'une adresse et un code à six chiffres se devinent.

## Emails

Quand `SMTP_HOST` est défini, l'inscription envoie un email de confirmation, `POST /recover` un email de réinitialisation et `POST /otp` un email de connexion. Sans lui, `POST /resend`, `POST /recover` et `POST /otp` répondent 503 `email_disabled`.

Chaque email porte un lien et un code de 6 chiffres. Le lien ouvre `SITE_URL` avec les paramètres `type` (`signup`, `recovery` ou `magiclink`) et `token` ; la page de l'application appelle aussitôt `POST /verify` avec ces deux valeurs, retire le jeton de l'URL et garde la session reçue. Le code sert quand le lien s'ouvrirait ailleurs, par exemple dans une application mobile : elle l'envoie à `POST /verify` avec le type et l'adresse. Pour une réinitialisation, l'application demande ensuite le nouveau mot de passe et l'envoie à `PUT /user`.

Le lien et le code d'un même email ne servent qu'une fois, à eux deux ; ils expirent au bout de 24 h (confirmation) ou 1 h (réinitialisation, connexion), et en demander de nouveaux invalide les précédents. Un code ne marche plus après 5 essais faux. Un compte reçoit au plus un email par minute et par usage. Utiliser un lien ou un code confirme l'adresse.

`POST /otp` crée un compte sans mot de passe pour une adresse inconnue, sauf avec `"create_user": false`. La connexion par mot de passe d'un tel compte échoue comme un mot de passe faux ; l'utilisateur peut en choisir un par `PUT /user`.

Quand un compte encore non confirmé est confirmé par un email de connexion ou de réinitialisation, et non par son email d'inscription, son mot de passe est effacé et ses sessions sont révoquées : quelqu'un qui aurait inscrit l'adresse d'un autre perd ainsi l'accès.

Avec `EMAIL_CONFIRMATION_REQUIRED=true`, l'inscription ne renvoie pas de session et la connexion par mot de passe d'un compte non confirmé répond `email_not_confirmed`. L'inscription répond alors 202 même pour une adresse déjà prise, pour ne pas révéler les comptes. Les comptes créés par `POST /admin/users` sont confirmés d'office.

Les emails partent en arrière-plan, après la réponse : un échec d'envoi apparaît dans les logs du service, pas dans la réponse.

## OAuth

Connexion avec Google ou GitHub, en « authorization code » avec PKCE et seulement lui : aucun jeton ne passe dans une URL.

1. L'application tire un `code_verifier` aléatoire (43 à 128 caractères), calcule `code_challenge`, le SHA-256 du vérificateur en base64url sans `=`, et envoie le navigateur sur `GET /auth/v1/authorize?provider=github&redirect_to=…&code_challenge=…&code_challenge_method=S256`.
2. Après la connexion chez le fournisseur, le navigateur revient sur `redirect_to?code=…`.
3. L'application échange ce code et son `code_verifier` contre une session par `POST /auth/v1/token?grant_type=pkce`.

`redirect_to` doit avoir l'origine de `SITE_URL` ou d'une des `ADDITIONAL_REDIRECT_URLS` ; absent, il vaut `SITE_URL`. L'état du flux dure 10 minutes, le code 5 minutes ; l'un et l'autre ne servent qu'une fois, et un mauvais `code_verifier` gâche le code.

À la première connexion, un compte existant avec la même adresse reçoit l'identité du fournisseur, à condition que le fournisseur ait vérifié l'adresse ; sinon le navigateur revient avec `error=email_not_verified`. Une adresse inconnue donne un compte sans mot de passe, déjà confirmé. Un compte non confirmé perd son mot de passe et ses sessions, comme avec un magic link. Les autres erreurs reviennent en `error=access_denied` (refus chez le fournisseur) ou `error=server_error` (détail dans les logs du service).

## Configuration

| Variable | Défaut | Rôle |
| --- | --- | --- |
| `DATABASE_URL` | obligatoire | Postgres ; le service crée et migre le schéma `auth` au démarrage |
| `GATEWAY_SECRET` | obligatoire | Secret propre au service, que le gateway envoie dans `X-Baseveo-Gateway-Secret` ; 32 octets au moins. Sans lui, toute route sauf `/healthz` répond 401 |
| `JWT_SIGNING_KEY` | obligatoire | Clé privée qui signe les access tokens ; seul ce service la détient. `auth generate-signing-key` en crée une |
| `JWT_PUBLIC_KEYS` | vide | Autres clés publiques encore acceptées, séparées par des virgules, par exemple l'ancienne clé pendant une rotation |
| `JWT_ISSUER` | `baseveo-auth` | Claim `iss` |
| `ACCESS_TOKEN_LIFETIME` | `15m` | Durée de vie des access tokens |
| `REFRESH_TOKEN_LIFETIME` | `720h` | Durée de vie des refresh tokens |
| `SMTP_HOST` | vide : emails désactivés | Serveur SMTP |
| `SMTP_PORT` | `587` | `465` pour TLS dès la connexion ; sinon STARTTLS dès que le serveur le propose |
| `SMTP_USERNAME`, `SMTP_PASSWORD` | vides | Identifiants SMTP, envoyés seulement sur une connexion chiffrée (ou vers localhost) |
| `SMTP_SENDER` | obligatoire avec `SMTP_HOST` | Expéditeur, par exemple `Baseveo <no-reply@example.com>` |
| `SITE_URL` | obligatoire avec `SMTP_HOST` ou un fournisseur OAuth | Page de l'application ouverte par les liens, et retour par défaut après OAuth, en http ou https |
| `ADDITIONAL_REDIRECT_URLS` | vide | Autres origines où OAuth peut revenir, séparées par des virgules (par exemple `http://localhost:3000`) |
| `PUBLIC_URL` | obligatoire avec un fournisseur OAuth | Adresse publique du gateway ; à déclarer chez chaque fournisseur comme `PUBLIC_URL/auth/v1/callback` |
| `OAUTH_GOOGLE_CLIENT_ID`, `OAUTH_GOOGLE_CLIENT_SECRET` | vides | Active la connexion Google |
| `OAUTH_GITHUB_CLIENT_ID`, `OAUTH_GITHUB_CLIENT_SECRET` | vides | Active la connexion GitHub |
| `EMAIL_CONFIRMATION_REQUIRED` | `false` | `true` refuse la connexion tant que l'adresse n'est pas confirmée ; demande `SMTP_HOST` |
| `PORT` | `8001` | Port d'écoute |

## Lancer

```bash
make build && ./bin/auth generate-signing-key
```

La commande affiche `JWT_SIGNING_KEY`, à donner à ce service, et `JWT_PUBLIC_KEYS`, à donner au gateway et à realtime. Puis :

```bash
DATABASE_URL=postgres://... JWT_SIGNING_KEY=... GATEWAY_SECRET=... ./bin/auth
```

Pour changer de clé sans coupure : ajouter la nouvelle clé publique à `JWT_PUBLIC_KEYS` du gateway et de realtime ; donner ici la nouvelle `JWT_SIGNING_KEY`, avec l'ancienne clé publique dans `JWT_PUBLIC_KEYS` ; retirer l'ancienne clé publique partout une durée d'access token plus tard (15 minutes par défaut).

## Vérifier

```bash
make check
```

Lance golangci-lint, les tests unitaires (avec le détecteur de race) puis la compilation.

Tests d'intégration, sur un Postgres jetable (ils suppriment le schéma `auth`) :

```bash
docker run -d --rm --name baseveo-auth-test-db -e POSTGRES_PASSWORD=test -p 127.0.0.1:55460:5432 postgres:18
BASEVEO_AUTH_TEST_DATABASE_URL='postgres://postgres:test@127.0.0.1:55460/postgres?sslmode=disable' make test-integration
docker stop baseveo-auth-test-db
```

## Pas encore fait

- MFA.
- OAuth : fournisseur OpenID Connect générique, retour vers un schéma d'application mobile (`myapp://`), liste des identités dans `GET /user`.
- Changement d'adresse email, modèles d'email personnalisables, nettoyage des jetons expirés et des comptes jamais confirmés.
- Limitation de débit : prévue dans le gateway. Sans lui, la connexion par mot de passe est exposée au bruteforce.
- Sans confirmation obligatoire, `POST /signup` répond encore 409 quand l'email existe déjà, ce qui révèle les comptes existants.

## Licence

Apache-2.0, voir `LICENSE`. Contributions signées avec `git commit -s` (DCO), voir `baseveo-docs/CONTRIBUTING.md`.
