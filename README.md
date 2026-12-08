# baseveo-auth

Authentification de Baseveo : inscription et connexion par email et mot de passe, connexion sans mot de passe par lien ou code reçu par email, connexion avec Google ou GitHub (OAuth), connexion anonyme, second facteur TOTP, confirmation d'adresse et réinitialisation du mot de passe par email, sessions, émission et rafraîchissement des JWT, administration des utilisateurs.

Fait partie de Baseveo, une plateforme backend-as-a-service open source. Vue d'ensemble des services : `baseveo-docs/architecture.md`. Choix de sécurité : `baseveo-docs/decisions/0002-jetons-et-mots-de-passe.md` `0012-emails-confirmation-et-reinitialisation.md`, `0013-magic-links-et-codes.md`, `0014-oauth.md` et `0023-mfa-totp-et-connexion-anonyme.md`.

## API

Les routes n'ont pas de préfixe : le gateway publie le service sous `/auth/v1` et retire ce préfixe avant de transmettre.

| Méthode et route | Corps | Réponse |
| --- | --- | --- |
| `POST /signup` | `{"email", "password", "data"}` ; `data`, facultatif, devient `user_metadata` | 201 et une session ; 202 `{"confirmation_sent": true}` si la confirmation est obligatoire |
| `POST /token?grant_type=password` | `{"email", "password"}` | 200 et une session |
| `POST /token?grant_type=refresh_token` | `{"refresh_token"}` | 200 et une nouvelle session |
| `POST /token?grant_type=pkce` | `{"auth_code", "code_verifier"}` | 200 et une session, après une connexion OAuth |
| `GET /user` | en-tête `Authorization: Bearer <access_token>` | 200 et l'utilisateur |
| `PUT /user` | en-tête `Authorization: Bearer <access_token>`, `{"password", "email", "data"}`, un champ au moins | 200 et l'utilisateur ; voir « Profil » |
| `POST /logout?scope=local` | en-tête `Authorization: Bearer <access_token>` ; `scope` vaut `local` (par défaut), `global` ou `others` | 204 |
| `POST /verify` | `{"type", "token"}` ou `{"type", "email", "code"}` ; `type` vaut `signup`, `recovery`, `magiclink`, `email_change` ou `invite` | 200 et une session |
| `POST /resend` | `{"email"}` | 202, qu'un email parte ou non |
| `POST /recover` | `{"email"}` | 202, qu'un email parte ou non |
| `POST /otp` | `{"email", "create_user", "data"}` ; `create_user` vaut `true` par défaut, `data` devient `user_metadata` d'un compte créé | 202, qu'un email parte ou non |
| `GET /authorize?provider&redirect_to&code_challenge&code_challenge_method=S256` | ouvert par le navigateur, sans clé API | 302 vers le fournisseur |
| `GET /callback` | ouvert par le fournisseur, sans clé API | 302 vers `redirect_to?code=…` ou `redirect_to?error=…` |
| `POST /anonymous` | `{"data"}`, facultatif, devient `user_metadata` | 201 et une session d'un utilisateur anonyme ; voir « Connexion anonyme » |
| `POST /factors` | en-tête `Authorization`, `{"factor_type": "totp", "friendly_name", "issuer"}` | 200 et `{"id", "factor_type", "friendly_name", "totp": {"secret", "uri", "qr_code"}}` ; voir « Second facteur » |
| `POST /factors/{id}/challenge` | en-tête `Authorization` | 200 et `{"id", "expires_at"}` |
| `POST /factors/{id}/verify` | en-tête `Authorization`, `{"challenge_id", "code"}` | 200 et une session `aal2` |
| `DELETE /factors/{id}` | en-tête `Authorization` | 204 |
| `GET /settings` | clé `anon` | 200 et `{"providers", "email_enabled", "email_confirmation_required", "mfa_enabled", "anonymous_sign_in_enabled"}` |
| `GET /admin/users?page=1&per_page=50&email=&anonymous=` | clé `service_role` | 200 et `{"users", "total"}` |
| `POST /admin/users` | clé `service_role`, `{"email", "password"}` | 201 et l'utilisateur, sans session |
| `GET /admin/users/{id}` | clé `service_role` | 200 et l'utilisateur, même supprimé en douceur |
| `PUT /admin/users/{id}` | clé `service_role`, `{"email", "password", "email_confirm", "user_metadata", "app_metadata", "ban_duration"}` | 200 et l'utilisateur |
| `DELETE /admin/users/{id}?soft=false` | clé `service_role` | 204 |
| `DELETE /admin/users/{id}/factors/{factor_id}` | clé `service_role` | 204 ; pour un utilisateur qui a perdu son appareil |
| `POST /admin/generate_link` | clé `service_role`, `{"type", "email", "password", "new_email", "data"}` | 200 et `{"action_link", "email_otp", "verification_type", "user"}`, sans email |
| `POST /invite` | clé `service_role`, `{"email", "data"}` | 201 et l'utilisateur ; un lien d'invitation part |
| `GET /.well-known/jwks.json` | | 200 et `{"keys"}`, les clés publiques acceptées ; cache public de 5 minutes |
| `GET /healthz` | | 200 |

Les routes `/admin` et `/invite` servent au Studio et au code serveur. Elles n'acceptent que le rôle `service_role`, lu dans l'en-tête `X-Baseveo-Role` posé par le gateway : 401 `missing_identity` sans cet en-tête, 403 `forbidden` pour `anon` ou un utilisateur connecté. La liste va du plus récent au plus ancien ; `email` filtre sur une partie de l'adresse, sans tenir compte de la casse ; `anonymous=true` ne garde que les utilisateurs anonymes, `false` que les autres ; `per_page` vaut au plus 1000. Créer un utilisateur applique les mêmes règles que l'inscription. Supprimer un utilisateur supprime ses sessions : ses refresh tokens ne marchent plus, mais ses access tokens restent valides jusqu'à leur expiration.

`PUT /admin/users/{id}` ne change que les champs envoyés :

- `email` s'applique aussitôt et compte comme confirmé ; il convertit un utilisateur anonyme, à qui un `password` seul est refusé (422 `anonymous_user`) ;
- `email_confirm: true` confirme l'adresse ;
- `user_metadata` et `app_metadata` se fusionnent comme `data` (voir « Profil ») ; `provider` et `providers` d'`app_metadata` sont tenus par le service et refusés (`reserved_metadata_key`) ;
- `ban_duration` vaut une durée (`24h`, `30m`) ou `none` pour lever le bannissement.

Un nouveau mot de passe ou un bannissement ferme toutes les sessions. Tant que le bannissement dure, la connexion répond 403 `user_banned`, mais seulement après un mot de passe, un lien ou un code valides : sans eux, la réponse reste celle d'un échec ordinaire.

`DELETE /admin/users/{id}?soft=true` garde la ligne, pour les tables qui la référencent sans `ON DELETE`. Il pose `deleted_at`, remplace l'adresse par `<id>@deleted.invalid` (qui libère l'adresse), efface le mot de passe, les métadonnées, les identités OAuth et les seconds facteurs, et ferme les sessions. Un tel utilisateur n'apparaît plus dans la liste, et ses jetons d'accès encore valides reçoivent `user_not_found` sur `GET /user`. Sans `soft`, la suppression est définitive, y compris d'un compte déjà supprimé en douceur.

`POST /admin/generate_link` crée le jeton d'un lien sans l'envoyer : le serveur de l'application l'envoie par ses propres moyens. `type` vaut :

- `signup` (crée l'utilisateur avec `password`, non confirmé) ;
- `invite` (crée l'utilisateur sans mot de passe) ;
- `magiclink` ou `recovery` (l'utilisateur doit exister, sinon 404 `user_not_found`) ;
- `email_change` (avec `new_email`).

Il demande `SITE_URL` (sinon 503 `links_disabled`), pas SMTP, et ne limite pas le nombre de liens.

`POST /invite` crée un utilisateur sans mot de passe et lui envoie un lien d'invitation. Le lien confirme l'adresse et ouvre une session, et l'utilisateur choisit ensuite un mot de passe par `PUT /user`. Une adresse déjà inscrite répond 409 `email_taken`.

Les access tokens sont signés deux fois, en ML-DSA-65 et en Ed25519, et ne sont valides que si les deux signatures le sont (décision 0015) : `alg` vaut `baseveo-ML-DSA-65-Ed25519` et `kid` nomme la clé. Un jeton pèse environ 5 Ko. Les tiers peuvent vérifier les jetons avec le paquet `accesstoken` de `baseveo-go` et les clés du JWKS, publiées sous le type `AKP` (clé ML-DSA-65 puis Ed25519 dans `pub`).

Une session vaut `{"access_token", "token_type": "bearer", "expires_in", "expires_at", "refresh_token", "user"}`.

Un utilisateur vaut `{"id", "email", "new_email", "created_at", "updated_at", "email_confirmed_at", "last_sign_in_at", "banned_until", "deleted_at", "user_metadata", "app_metadata", "is_anonymous", "factors"}`. Les dates absentes valent `null`, `new_email` aussi hors d'un changement d'adresse en cours, et `email` pour un utilisateur anonyme. `factors` liste les seconds facteurs, du plus ancien au plus récent : `{"id", "friendly_name", "factor_type", "status", "created_at", "updated_at"}`.

Le jeton d'accès porte, en plus de l'identité et des métadonnées, `aal` (`aal1` ou `aal2`), `amr` (`[{"method", "timestamp"}]`, les moyens d'authentification de la session : `password`, `otp`, `magiclink`, `oauth`, `anonymous`, `totp`) et `is_anonymous`. `last_sign_in_at` change à chaque nouvelle session (mot de passe, lien, code, OAuth), pas au renouvellement.

## Profil

`PUT /user` accepte trois champs. Chacun est vérifié avant que rien ne change : un champ refusé laisse le compte tel qu'il était.

- **`data`** se fusionne dans `user_metadata` : une clé envoyée remplace celle du même nom, une clé à `null` est retirée, les autres restent. Le résultat ne doit pas dépasser 4 Kio en JSON compact (`metadata_too_large`), et `app_metadata` non plus.
- **`password`** ferme les autres sessions et annule un changement d'adresse en cours : c'est ce qui reprend la main sur un compte volé.
- **`email`** demande un changement d'adresse, que seul le lien envoyé à la nouvelle adresse confirme. Un avis part vers l'ancienne adresse ; il conseille de changer de mot de passe, ce qui annule le changement. La réponse donne l'adresse en attente dans `new_email`, et elle est la même que la nouvelle adresse soit libre ou non. Si elle est prise au moment de la confirmation, `POST /verify` répond 409 `email_taken`. Le code de l'email se vérifie avec `type` `email_change` et l'adresse actuelle du compte, que l'application connaît. Une seconde demande dans la minute répond 429 `rate_limited` (raison `email_sent_recently`, en-tête `Retry-After`). Sans SMTP, la demande répond 503 `email_disabled`.

Dès qu'un utilisateur a un facteur vérifié, `password` et `email` demandent une session `aal2` (403 `insufficient_aal` sinon) : un mot de passe volé ne suffit pas à prendre le compte. Un utilisateur anonyme ne choisit un mot de passe qu'après avoir confirmé une adresse (422 `anonymous_user`).

## Second facteur

Codes TOTP de RFC 6238 (SHA-1, 6 chiffres, 30 secondes), ceux des applications d'authentification. Il faut `MFA_ENCRYPTION_KEY` ; sans elle, les routes `/factors` répondent 503 `mfa_disabled`.

1. `POST /factors` crée un facteur `unverified` et rend son secret, une seule fois : en texte (`secret`), en URI `otpauth://` (`uri`) et en QR code SVG à afficher dans une balise `<img>` (`qr_code`). `issuer`, le nom affiché dans l'application, vaut par défaut l'hôte de `SITE_URL`.
2. `POST /factors/{id}/challenge` ouvre un défi de 5 minutes, lié à la session de la requête.
3. `POST /factors/{id}/verify` vérifie le code. Un code juste vérifie le facteur s'il ne l'était pas, élève la session à `aal2` et répond une nouvelle session ; le jeton d'accès précédent reste `aal1` jusqu'à son expiration, et un renouvellement garde le niveau.

Le code du pas précédent et celui du suivant sont aussi acceptés, mais un code déjà accepté pour un facteur est refusé, même encore affiché. Un défi ne sert qu'une fois et ne marche plus après 5 codes faux. `friendly_name` (100 caractères au plus) est unique parmi les facteurs d'un utilisateur, qui en a au plus 10 ; un seul peut rester non vérifié, et en créer un autre le remplace.

Dès qu'un facteur est vérifié, en enregistrer un autre ou en supprimer un demande une session `aal2` (403 `insufficient_aal`). Un administrateur supprime le facteur d'un utilisateur qui a perdu son appareil par `DELETE /admin/users/{id}/factors/{factor_id}`. Un utilisateur anonyme ne peut pas enregistrer de facteur (403 `anonymous_user`).

Le secret est chiffré en AES-256-GCM avec `MFA_ENCRYPTION_KEY`, lié à l'identifiant du facteur : une copie de la base seule ne donne pas les seconds facteurs. Perdre la clé rend les facteurs inutilisables : il faut alors les supprimer par la route d'administration.

## Connexion anonyme

Avec `ANONYMOUS_SIGN_IN_ENABLED=true`, `POST /anonymous` crée un utilisateur sans adresse ni mot de passe et lui ouvre une session (sinon 403 `anonymous_sign_in_disabled`). Son `email` vaut `null`, `is_anonymous` vaut `true` et `app_metadata.provider` `anonymous` ; son rôle Postgres reste `authenticated`, et une politique RLS distingue les anonymes par `baseveo.is_anonymous()`.

Pour garder ses données en s'inscrivant, l'utilisateur envoie `PUT /user` avec `email` : un lien de confirmation part vers cette adresse, sans avis puisqu'il n'y en a pas d'ancienne. Le lien (`POST /verify`, `type` `email_change`, avec `token`) pose l'adresse, la confirme, passe `is_anonymous` à `false` et ajoute `email` à `providers`. Le compte garde son identifiant, donc ses lignes. L'utilisateur choisit ensuite un mot de passe par `PUT /user`. Sans SMTP, la conversion répond 503 `email_disabled` ; `PUT /admin/users/{id}` avec `email` convertit aussitôt.

La limite de débit du gateway freine les créations en masse. Aucun compte anonyme n'est purgé automatiquement : `GET /admin/users?anonymous=true` les liste pour le faire.

## Métadonnées dans les politiques

`user_metadata`, que l'utilisateur écrit, et `app_metadata`, que seul `service_role` écrit, sont aussi des claims du jeton d'accès. Un changement n'y apparaît qu'au renouvellement de la session. `app_metadata` contient `provider` (premier moyen de connexion : `email`, `google`, `github`) et `providers` (tous ceux utilisés), tenus par le service. Les politiques RLS lisent les deux par `baseveo.user_metadata()` et `baseveo.app_metadata()`. Seul `app_metadata` convient pour décider d'un accès. Elles lisent aussi tous les claims par `baseveo.jwt()`, le niveau de la session par `baseveo.aal()` et l'anonymat par `baseveo.is_anonymous()` : `USING (baseveo.aal() = 'aal2')` exige un second facteur. 

## Erreurs

Format de la décision 0016 : `{"error", "message"}`, plus des champs facultatifs qui n'apparaissent que s'ils ont une valeur : `reason` (cas précis), `parameter` (champ du corps ou paramètre d'URL en cause, ou `body`), `position` (caractère du corps JSON où la lecture a échoué, à partir de 1), `expected` (valeurs acceptées) et `suggestion` (valeur acceptée la plus proche).

| `error` | `reason` |
| --- | --- |
| `invalid_request` | `invalid_json`, `unknown_field`, `invalid_field_type`, `body_too_large` (statut 413, au-delà de 1 Mio), `unknown_link_type`, `invalid_field_combination`, `invalid_code_challenge`, `invalid_integer`, `empty_update`, `metadata_too_large`, `reserved_metadata_key`, `unknown_scope`, `invalid_duration`, `invalid_boolean`, `unknown_factor_type`, `friendly_name_too_long` |
| `mfa_verification_failed` | `unknown_challenge` (défi inconnu, ou d'un autre facteur ou d'une autre session), `challenge_expired`, `challenge_used`, `too_many_attempts`, `invalid_code` (code faux ou déjà accepté) |
| `rate_limited` | `email_sent_recently` (statut 429) |
| `invalid_grant` | `invalid_credentials` (email inconnu ou mot de passe faux, sans distinction), `unknown_refresh_token`, `refresh_token_expired`, `refresh_token_reused` (la session est alors fermée), `session_revoked`, `invalid_auth_code`, `code_verifier_mismatch`, `user_not_found` (compte supprimé entre le code OAuth et son échange) |
| `invalid_link` | `unknown_link` (lien inconnu ou remplacé par un email plus récent), `link_used`, `link_expired`, `invalid_code` (code faux, expiré ou épuisé, ou adresse inconnue, sans distinction) |
| `weak_password` | `password_too_short` (moins de 15 caractères), `password_too_long` (plus de 256 octets), `password_too_common` (dans la liste embarquée des mots de passe fuités), `password_contains_email` (contient l'adresse, ou la partie avant `@` dès 4 caractères) |
| `invalid_token` | `missing_token`, `invalid_token`, `token_expired` (renouveler la session), `user_not_found` (compte supprimé depuis), `session_revoked` (session fermée pendant une vérification de facteur) |
| `not_found` | `unknown_route` |

Les règles de mot de passe suivent NIST SP 800-63B : longueur d'abord, pas de règle de composition. La liste des mots de passe courants est embarquée (`internal/password/common_passwords.txt`, environ 11 000 entrées) : aucun mot de passe, ni morceau de son empreinte, ne sort du service. Elle vient de la liste « 1 million » de SecLists (licence MIT, voir `common_passwords.LICENSE`), réduite aux entrées de 15 caractères ou plus, en minuscules ; la comparaison ignore la casse.

Autres valeurs de `error`, sans `reason` : `invalid_email`, `email_taken`, `unsupported_grant_type`, `unsupported_provider`, `invalid_redirect`, `invalid_state`, `email_not_confirmed`, `email_disabled`, `links_disabled`, `user_banned` (statut 403), `mfa_disabled` (503), `insufficient_aal` (403), `anonymous_user`, `anonymous_sign_in_disabled` (403), `factor_not_found` (404), `factor_name_taken` (409), `too_many_factors` (422), `method_not_allowed` (avec l'en-tête `Allow`), `missing_identity`, `forbidden`, `user_not_found` et `internal_error`.

Une raison n'est précise que si elle ne révèle rien sur les autres comptes : un lien, un refresh token ou un code d'autorisation sont des secrets aléatoires que seul leur détenteur peut présenter, alors qu'une adresse et un code à six chiffres se devinent.

## Emails

Quand `SMTP_HOST` est défini, l'inscription envoie un email de confirmation, `POST /recover` un email de réinitialisation et `POST /otp` un email de connexion. Sans lui, `POST /resend`, `POST /recover` et `POST /otp` répondent 503 `email_disabled`.

Chaque email porte un lien et un code de 6 chiffres. Le lien ouvre `SITE_URL` avec les paramètres `type` (`signup`, `recovery`, `magiclink`, `email_change` ou `invite`) et `token` ; la page de l'application appelle aussitôt `POST /verify` avec ces deux valeurs, retire le jeton de l'URL et garde la session reçue. Le code sert quand le lien s'ouvrirait ailleurs, par exemple dans une application mobile : elle l'envoie à `POST /verify` avec le type et l'adresse. Pour une réinitialisation, l'application demande ensuite le nouveau mot de passe et l'envoie à `PUT /user`.

Le lien et le code d'un même email ne servent qu'une fois, à eux deux ; ils expirent au bout de 24 h (confirmation, changement d'adresse, invitation) ou 1 h (réinitialisation, connexion), et en demander de nouveaux invalide les précédents. Un code ne marche plus après 5 essais faux. Un compte reçoit au plus un email par minute et par usage. Utiliser un lien ou un code confirme l'adresse.

`POST /otp` crée un compte sans mot de passe pour une adresse inconnue, sauf avec `"create_user": false`. La connexion par mot de passe d'un tel compte échoue comme un mot de passe faux ; l'utilisateur peut en choisir un par `PUT /user`.

Quand un compte encore non confirmé est confirmé par un email de connexion ou de réinitialisation, et non par son email d'inscription, son mot de passe est effacé et ses sessions sont révoquées : quelqu'un qui aurait inscrit l'adresse d'un autre perd ainsi l'accès.

Avec `EMAIL_CONFIRMATION_REQUIRED=true`, l'inscription ne renvoie pas de session et la connexion par mot de passe d'un compte non confirmé répond `email_not_confirmed`. L'inscription répond alors 202 même pour une adresse déjà prise, pour ne pas révéler les comptes. Les comptes créés par `POST /admin/users` sont confirmés d'office.

Sans confirmation obligatoire, `POST /signup` répond 409 `email_taken` à une adresse déjà inscrite. Une réponse identique dans les deux cas est impossible : une inscription réussie ouvre une session, qu'on ne peut pas donner pour un compte existant. GoTrue fait de même. Une application qui ne veut pas révéler ses comptes active `EMAIL_CONFIRMATION_REQUIRED` ; dans l'autre cas, la limite de débit du gateway freine l'énumération.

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
| `MFA_ENCRYPTION_KEY` | vide : second facteur désactivé | Clé AES-256 en base64 qui chiffre les secrets TOTP ; `auth generate-mfa-key` en crée une. À garder hors de la base, et à ne pas perdre |
| `ANONYMOUS_SIGN_IN_ENABLED` | `false` | `true` ouvre `POST /anonymous` |
| `PORT` | `8001` | Port d'écoute |

## Lancer

```bash
make build && ./bin/auth generate-signing-key
```

La commande affiche `JWT_SIGNING_KEY`, à donner à ce service, et `JWT_PUBLIC_KEYS`, à donner au gateway et à realtime. `./bin/auth generate-mfa-key` affiche de même une `MFA_ENCRYPTION_KEY`. Puis :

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

- Second facteur : WebAuthn et passkeys, codes de secours, SMS ; rotation de `MFA_ENCRYPTION_KEY`.
- Connexion anonyme : conversion par le code à 6 chiffres (seul le lien marche, faute d'adresse actuelle à donner), liaison d'une identité OAuth, CAPTCHA.
- OAuth : fournisseur OpenID Connect générique, retour vers un schéma d'application mobile (`myapp://`), liste des identités dans `GET /user`.
- `redirect_to` dans les liens envoyés par email, modèles d'email personnalisables, nettoyage des jetons expirés et des comptes jamais confirmés.

## Licence

Apache-2.0, voir `LICENSE`. Contributions signées avec `git commit -s` (DCO), voir `baseveo-docs/CONTRIBUTING.md`.
