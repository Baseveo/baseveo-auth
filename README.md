# baseveo-auth

Baseveo authentication: sign-up and sign-in with email and password, passwordless sign-in through a link or code received by email, sign-in with Google, GitHub, Apple, Microsoft or any OpenID Connect provider (OAuth), anonymous sign-in, TOTP second factor, address confirmation and password reset by email, sessions, JWT issuance and refresh, user administration.

Part of [Baseveo](https://github.com/Baseveo), an open source backend-as-a-service platform.

## API

Routes have no prefix: the gateway publishes the service under `/auth/v1` and removes this prefix before forwarding.

| Method and route | Body | Response |
| --- | --- | --- |
| `POST /signup` | `{"email", "password", "data", "redirect_to"}`; `data`, optional, becomes `user_metadata`; `redirect_to`: see "Emails" | 201 and a session; 202 `{"confirmation_sent": true}` if confirmation is mandatory (the default when SMTP is configured), even for an address already taken |
| `POST /token?grant_type=password` | `{"email", "password"}` | 200 and a session; 429 after 10 failed sign-ins for the address within 15 minutes, see "Errors" |
| `POST /token?grant_type=refresh_token` | `{"refresh_token"}` | 200 and a new session |
| `POST /token?grant_type=pkce` | `{"auth_code", "code_verifier"}` | 200 and a session, after an OAuth sign-in |
| `GET /user` | `Authorization: Bearer <access_token>` header | 200 and the user |
| `PUT /user` | `Authorization: Bearer <access_token>` header, `{"password", "email", "data", "redirect_to", "current_password", "nonce"}`, at least one of the first three | 200 and the user; see "Profile" |
| `POST /reauthenticate` | `Authorization: Bearer <access_token>` header | 202; emails a code to the user's address, for the `nonce` of `PUT /user` from the same session; see "Profile" |
| `POST /logout?scope=local` | `Authorization: Bearer <access_token>` header; `scope` is `local` (default), `global` or `others` | 204 |
| `POST /verify` | `{"type", "token"}` or `{"type", "email", "code"}`; `type` is `signup`, `recovery`, `magiclink`, `email_change` or `invite` | 200 and a session; 200 and `{"message"}`, without a session, for the first of the two confirmations of a secure email change |
| `POST /resend` | `{"email", "redirect_to"}` | 202, whether or not an email is sent |
| `POST /recover` | `{"email", "redirect_to"}` | 202, whether or not an email is sent |
| `POST /otp` | `{"email", "create_user", "data", "redirect_to"}`; `create_user` is `true` by default, `data` becomes the `user_metadata` of a created account; with `SIGNUP_ENABLED=false` no account is created | 202, whether or not an email is sent |
| `GET /authorize?provider&redirect_to&code_challenge&code_challenge_method=S256` | opened by the browser, without an API key | 302 to the provider |
| `GET /callback` | opened by the provider, without an API key | 302 to `redirect_to?code=…` or `redirect_to?error=…` |
| `POST /callback` | form posted by Apple, without an API key | 303 to `redirect_to?code=…` or `redirect_to?error=…` |
| `POST /anonymous` | `{"data"}`, optional, becomes `user_metadata` | 201 and a session for an anonymous user; see "Anonymous sign-in" |
| `POST /factors` | `Authorization` header, `{"factor_type": "totp", "friendly_name", "issuer"}` | 200 and `{"id", "factor_type", "friendly_name", "totp": {"secret", "uri", "qr_code"}}`; see "Second factor" |
| `POST /factors/{id}/challenge` | `Authorization` header | 200 and `{"id", "expires_at"}` |
| `POST /factors/{id}/verify` | `Authorization` header, `{"challenge_id", "code"}` | 200 and an `aal2` session |
| `DELETE /factors/{id}` | `Authorization` header | 204 |
| `POST /recovery-codes` | `Authorization` header | 200 and `{"codes"}`, 10 new codes that replace the previous ones; see "Recovery codes" |
| `GET /recovery-codes` | `Authorization` header | 200 and `{"remaining", "created_at"}` |
| `POST /recovery-codes/verify` | `Authorization` header, `{"code"}` | 200 and an `aal2` session |
| `GET /settings` | `anon` key | 200 and `{"providers", "signup_enabled", "email_enabled", "email_confirmation_required", "mfa_enabled", "anonymous_sign_in_enabled", "password_min_length"}` |
| `GET /admin/users?page=1&per_page=50&email=&anonymous=` | `service_role` key | 200 and `{"users", "total"}` |
| `POST /admin/users` | `service_role` key, `{"email", "password"}` | 201 and the user, without a session |
| `GET /admin/users/{id}` | `service_role` key | 200 and the user, even if soft-deleted |
| `PUT /admin/users/{id}` | `service_role` key, `{"email", "password", "email_confirm", "user_metadata", "app_metadata", "ban_duration"}` | 200 and the user |
| `DELETE /admin/users/{id}?soft=false` | `service_role` key | 204 |
| `DELETE /admin/users/{id}/factors/{factor_id}` | `service_role` key | 204; for a user who lost their device |
| `POST /admin/generate_link` | `service_role` key, `{"type", "email", "password", "new_email", "data", "redirect_to"}` | 200 and `{"action_link", "email_otp", "verification_type", "user"}`, without an email |
| `POST /invite` | `service_role` key, `{"email", "data", "redirect_to"}` | 201 and the user; an invitation link is sent |
| `GET /session` | the server of an application, with a session | 200 and `{"user", "session": {"aal", "amr"}}`: how the user signed in, which other clients read in their access token |
| `POST /realtime-token` | the server of an application, with a session | 200 and `{"token", "expires_at"}`; see "Realtime" |
| `POST /internal/sessions/resolve` | the gateway only, `{"credential", "access_token"}`; `access_token`, optional, is `true` for a call of an edge function | 200 and `{"claims"}`, and `access_token` when asked; see "Sessions of server-rendered applications" |
| `GET /.well-known/jwks.json` | | 200 and `{"keys"}`, the accepted public keys; public cache of 5 minutes |
| `GET /healthz` | | 200 and `{"service":"auth","status":"ok","version"}`: the release tag, or `dev` for a local build; through the gateway, `GET /auth/v1/healthz` with an API key |
| `GET /readyz` | | Whether the service can serve requests now: 200, or 503 when the database does not answer, see [Readiness](#readiness) |

The `/admin` and `/invite` routes serve Studio and server code. They only accept the `service_role` role, read from the `X-Baseveo-Role` header set by the gateway: 401 `missing_identity` without this header, 403 `forbidden` for `anon` or a signed-in user. The list goes from newest to oldest; `email` filters on part of the address, case-insensitively; `anonymous=true` keeps only anonymous users, `false` only the others; `per_page` is at most 1000. Creating a user applies the same rules as sign-up. Deleting a user deletes their sessions: their refresh tokens stop working, but their access tokens stay valid until they expire.

Access tokens are checked by signature alone, without a database lookup, so signing out, banning a user or deleting them ends their sessions but not the access tokens already issued: those stay valid until they expire, 15 minutes by default (`ACCESS_TOKEN_LIFETIME`). Shorten that lifetime when a ban or sign-out must take effect sooner.

`PUT /admin/users/{id}` only changes the fields sent:

- `email` applies immediately and counts as confirmed; it converts an anonymous user, for whom a `password` alone is refused (422 `anonymous_user`);
- `email_confirm: true` confirms the address;
- `user_metadata` and `app_metadata` are merged like `data` (see "Profile"); `app_metadata`'s `provider` and `providers` are maintained by the service and refused (`reserved_metadata_key`);
- `ban_duration` is a duration (`24h`, `30m`) or `none` to lift the ban.

A new password or a ban closes all sessions. While the ban lasts, sign-in answers 403 `user_banned`, but only after a valid password, link or code: without them, the response stays that of an ordinary failure.

`DELETE /admin/users/{id}?soft=true` keeps the row, for tables that reference it without `ON DELETE`. It sets `deleted_at`, replaces the address with `<id>@deleted.invalid` (which frees the address), erases the password, metadata, OAuth identities and second factors, and closes the sessions. Such a user no longer appears in the list, and their still valid access tokens get `user_not_found` on `GET /user`. Without `soft`, deletion is permanent, including for an account that was already soft-deleted.

`POST /admin/generate_link` creates a link's token without sending it: the application's server sends it by its own means. `type` is:

- `signup` (creates the user with `password`, unconfirmed);
- `invite` (creates the user without a password);
- `magiclink` or `recovery` (the user must exist, otherwise 404 `user_not_found`);
- `email_change` (with `new_email`): the link changes the address alone, even with secure email change, since the administrator stands in for the current address.

It requires `SITE_URL` (otherwise 503 `links_disabled`), not SMTP, and does not limit the number of links.

`POST /invite` creates a user without a password and sends them an invitation link. The link confirms the address and opens a session, and the user then chooses a password through `PUT /user`: the link counts as the fresh proof that a password needs (see "Profile"), for 5 minutes. An address already registered answers 409 `email_taken`.

Access tokens are signed twice, with ML-DSA-65 and Ed25519, and are only valid if both signatures are: `alg` is `baseveo-ML-DSA-65-Ed25519` and `kid` names the key. A token weighs about 5 KB. Third parties can verify tokens with `baseveo-go`'s `accesstoken` package and the JWKS keys, published with type `AKP` (ML-DSA-65 then Ed25519 key in `pub`).

A session is `{"access_token", "token_type": "bearer", "expires_in", "expires_at", "refresh_token", "user"}`.

A refresh token works once. Using it and storing the next one is a single transaction: when auth fails in between, neither happens and the token still works. When the answer is lost after that, on a cut connection or behind a 503 or 504 from the gateway, the token is already used. Presenting it again then ends the session (`refresh_token_reused`), as for a stolen token, and the user signs in again.

A user is `{"id", "email", "new_email", "created_at", "updated_at", "email_confirmed_at", "last_sign_in_at", "banned_until", "deleted_at", "user_metadata", "app_metadata", "is_anonymous", "factors"}`. Absent dates are `null`, as is `new_email` outside a pending email change, and `email` for an anonymous user. `factors` lists the second factors, from oldest to newest: `{"id", "friendly_name", "factor_type", "status", "created_at", "updated_at"}`.

Besides identity and metadata, the access token carries `aal` (`aal1` or `aal2`), `amr` (`[{"method", "timestamp"}]`, the session's authentication methods: `password`, `otp`, `magiclink`, `oauth`, `anonymous`, `totp`, `recovery_code`) and `is_anonymous`. `last_sign_in_at` changes with each new session (password, link, code, OAuth), not on refresh.

## Profile

`PUT /user` accepts three fields. Each one is checked before anything changes: a refused field leaves the account as it was.

- **`data`** is merged into `user_metadata`: a key sent replaces the key of the same name, a key set to `null` is removed, the others stay. The result must not exceed 1 KiB in compact JSON (`metadata_too_large`); `app_metadata` must not exceed 512 bytes, its `provider` and `providers` keys included. Both travel in every access token, which must fit in a proxy's 8 KB header line: see "Metadata in policies".
- **`password`** closes the other sessions and cancels a pending email change: that is how a stolen account is taken back.
- **`email`** requests an email change. With secure email change (`SECURE_EMAIL_CHANGE_ENABLED`, on by default), a link goes to each address, and the address changes once both are used, in either order: the first answers 200 with `{"message"}` and no session, the second answers with a session as usual. Each link warns that a change the user did not ask for is cancelled by changing the password. With `SECURE_EMAIL_CHANGE_ENABLED=false`, only the link sent to the new address confirms the change, and a notice goes to the old address; it advises changing the password, which cancels the change. A new request starts over: a confirmation of an earlier one no longer counts. The response gives the pending address in `new_email`, and it is the same whether or not the new address is free. If the address is taken at confirmation time, `POST /verify` answers 409 `email_taken`. The email's code is verified with `type` `email_change` and the account's current address, which the application knows. A second request within the minute answers 429 `rate_limited` (reason `email_sent_recently`, `Retry-After` header). Without SMTP, the request answers 503 `email_disabled`.

As soon as a user has a verified factor, `password` and `email` require an `aal2` session (403 `insufficient_aal` otherwise): a stolen password is not enough to take over the account.

`password` and `email` also require a fresh proof of identity, given for this change in this session, however recent the session: a stolen access token, or a session taken over on an unlocked device, must not be enough to lock the owner out. The proof is one of:

- `current_password`, sent with the change, for users who have a password. A wrong one answers 400 `reauthentication_not_valid` (`parameter` `current_password`) and counts as a failed sign-in of the address: 10 within 15 minutes give 429 `rate_limited` (reason `too_many_sign_in_attempts`, `Retry-After`), for sign-ins too.
- `nonce`: the six-digit code that `POST /reauthenticate` emails to the current address, for users without a password (OAuth, email links). It only works in the session that asked for it, once, within 5 minutes. At most one email per minute (429 `rate_limited`, reason `email_sent_recently`, beyond). A wrong, used or expired code answers 400 `reauthentication_not_valid` (`parameter` `nonce`) and counts as a wrong email code (see "Emails"). `POST /reauthenticate` answers 503 `email_disabled` without SMTP and 422 `anonymous_user` for an anonymous user.
- A proof the session itself made less than 5 minutes ago: a second factor or recovery code verified in it (a new challenge, not the aal2 the session already had), or the password recovery or invitation link or code that opened it. It covers one change; a refused field does not use it.

Without a proof, `PUT /user` answers 401 `reauthentication_needed`, with `expected` `["current_password", "nonce"]`. `data` alone needs none, nor does an anonymous user giving their first address and then, in the session that confirmed it, a password. Administration routes (`service_role`) need none. An anonymous user can only choose a password after confirming an address (422 `anonymous_user`).

## Second factor

RFC 6238 TOTP codes (SHA-1, 6 digits, 30 seconds), those of authenticator apps. An MFA key (`MFA_ENCRYPTION_KEY` or `MFA_ENCRYPTION_KEYS`) is required; without one, the `/factors` and `/recovery-codes` routes answer 503 `mfa_disabled`.

1. `POST /factors` creates an `unverified` factor and returns its secret, only once: as text (`secret`), as an `otpauth://` URI (`uri`) and as an SVG QR code to display in an `<img>` tag (`qr_code`). `issuer`, the name shown in the app, defaults to the host of `SITE_URL`.
2. `POST /factors/{id}/challenge` opens a 5-minute challenge, tied to the request's session.
3. `POST /factors/{id}/verify` checks the code. A correct code verifies the factor if it was not verified yet, raises the session to `aal2` and returns a new session; the previous access token stays `aal1` until it expires, and a refresh keeps the level.

The codes of the previous and next steps are also accepted, but a code already accepted for a factor is refused, even if still displayed. A challenge can be used only once and stops working after 5 wrong codes. A user gets at most 10 wrong codes over any 15 minutes, TOTP and recovery codes together and whatever the number of challenges: beyond that, `POST /factors/{id}/verify` and `POST /recovery-codes/verify` answer 429 `rate_limited`, reason `too_many_factor_attempts`, with `Retry-After` set to when the oldest wrong code leaves the window, even for a correct code. Codes refused this way do not count, and a correct code clears the count. `friendly_name` (100 characters at most) is unique among a user's factors, of which there are at most 10; only one can stay unverified, and creating another one replaces it.

As soon as a factor is verified, enrolling another one or deleting one requires an `aal2` session (403 `insufficient_aal`). An administrator deletes the factor of a user who lost their device through `DELETE /admin/users/{id}/factors/{factor_id}`. An anonymous user cannot enroll a factor (403 `anonymous_user`).

The secret is encrypted with AES-256-GCM under the MFA key, with a random nonce, bound to the factor's ID and to the key's ID: a copy of the database alone does not give away the second factors. Losing the key makes the factors unusable: start the service without any MFA key, then delete them through the administration route. To replace the key, see "Rotating the MFA key".

### Recovery codes

Recovery codes stand in for the second factor of a user who lost their device, without waiting for an administrator.

1. `POST /recovery-codes` returns 10 codes such as `7k2mq-x9df4`, only once: the application shows them to the user, who keeps them somewhere safe. It needs a verified factor (422 `no_verified_factor` otherwise) and an `aal2` session, and replaces any previous codes.
2. After a sign-in with their password, a user without their device sends one of them to `POST /recovery-codes/verify`, in place of a challenge and a TOTP code. A correct code raises the session to `aal2` (`amr` method `recovery_code`) and returns a new session, with which the user deletes the lost factor and enrolls a new one. A code works once; a wrong or used code gives 400 `mfa_verification_failed` with reason `invalid_code`.
3. `GET /recovery-codes` returns how many codes remain unused and when they were created (`null` without codes), so that the application can suggest new ones when few remain.

A code has 10 characters of Crockford's base32 (50 bits): hyphens, spaces and capitals are ignored, and `i`, `l` and `o` are read as `1`, `1` and `0`. Only an HMAC-SHA256 of each code, under a key derived from the MFA key and bound to the user, is stored, with the ID of that key: a copy of the database alone does not give away the codes. Deleting a user's last verified factor, by the user or an administrator, deletes their codes.

### Rotating the MFA key

Several MFA keys can be configured: all of them open secrets and recognize recovery codes, and the one named by `MFA_ENCRYPTION_KEY_ID` encrypts new ones. `MFA_ENCRYPTION_KEY`, the single key of earlier versions, is the key `legacy`. To replace it:

1. Deploy this version everywhere with the current key alone. Nothing changes in the database apart from the new `key_id` columns.
2. Generate a key (`auth generate-mfa-key`) and add it to every instance, still writing with the current key: `MFA_ENCRYPTION_KEYS=2027:<new key>` and `MFA_ENCRYPTION_KEY_ID=legacy`. Restart them all before going on, so that every instance reads the new key before any of them writes with it.
3. Write with the new key on every instance: `MFA_ENCRYPTION_KEY_ID=2027`.
4. Run `auth mfa-keys rotate` once, with the same settings. It reseals every TOTP secret under the writing key in batches (`-batch-size`, 500 by default), each change applying only to the secret it read, so sign-ins go on meanwhile. Stopped, it resumes from what is left when run again. Its log gives counts and the IDs of the factors it could not open, never a secret.
5. Run `auth mfa-keys status`: for each key, how many factors and unused recovery codes still need it. Recovery codes cannot be resealed, since only their digests are stored: the previous key stays needed until those codes are used or generated again. Ask the users concerned to generate new codes, or delete the codes after warning them.
6. Remove the previous key once `status` shows nothing left for it. Keep it, with the backups, as long as a backup taken before the rotation may be restored: a restored factor or code needs the key that wrote it.

The service refuses to start when a factor or an unused recovery code needs a key that is not configured, and names the key with its counts. Up to step 2, an earlier version can be put back as it is. From step 3, first write with `legacy` again and run `auth mfa-keys rotate`, then put back the earlier version: recovery codes generated under the new key will not work with it, and their users have to generate them again.

## Anonymous sign-in

With `ANONYMOUS_SIGN_IN_ENABLED=true`, which needs `SIGNUP_ENABLED=true`, `POST /anonymous` creates a user without an address or password and opens a session for them (otherwise 403 `anonymous_sign_in_disabled`). Their `email` is `null`, `is_anonymous` is `true` and `app_metadata.provider` is `anonymous`; their Postgres role stays `authenticated`, and an RLS policy tells anonymous users apart with `baseveo.is_anonymous()`.

To keep their data when signing up, the user sends `PUT /user` with `email`: a confirmation link goes to that address, without a notice since there is no old address. The link (`POST /verify`, `type` `email_change`, with `token`) sets the address, confirms it, sets `is_anonymous` to `false` and adds `email` to `providers`. The account keeps its ID, and therefore its rows. The user then chooses a password through `PUT /user`, from the session the link opened and within 5 minutes, without another proof (see "Profile"). Without SMTP, conversion answers 503 `email_disabled`; `PUT /admin/users/{id}` with `email` converts immediately.

The gateway's rate limit slows mass creation. No anonymous account is purged automatically: `GET /admin/users?anonymous=true` lists them to do it.

## Sessions of server-rendered applications

The server of an application can sign users in without giving their browser any token. The browser holds one opaque credential in an `HttpOnly` cookie, and the gateway has it checked here on every request. The guide for applications is [Server rendering](https://baseveo.com/docs/guides/server-rendering/).

The gateway names the application in the `X-Baseveo-Application` header, once it has checked the application's key. The routes then keep their inputs, with these differences:

- a route that opens a session answers `{"user", "session": {"credential", "expires_at"}}` instead of tokens, `expires_at` being the end of the session in RFC 3339;
- `grant_type=refresh_token` answers 400 `unsupported_grant_type`: there is nothing to refresh;
- routes for a signed-in user take the caller from the session that the gateway checked, not from an access token. Their refusals are 401 `invalid_session`.

The credential is `bvs_` followed by 256 random bits. Only its SHA-256 is stored. It never changes with time, only in two cases:

- **A second factor or a recovery code** gives a new credential at `aal2`. The old one keeps working at its own level, without the fresh proof, until the new one is first used; so an answer lost on the way costs another code, not the session.
- **A password change** answers with a new credential, and the old one stops at once. The new password, the end of the other sessions and the new credential are one transaction.

A session ends after `SSR_SESSION_INACTIVITY` without a request, and after `SSR_SESSION_LIFETIME` in any case. Both limits are checked on every request. The last use is written at most every 5 minutes, so that a session can end up to 5 minutes before its full inactivity limit, never after. A sign-out, a ban or a deletion applies to every check that starts after it.

`POST /internal/sessions/resolve` is that check. It needs `X-Baseveo-Internal: gateway`, which the gateway only adds to its own calls, and answers 404 `not_found` without it. The claims are those of an access token, with `credential_id` in addition, which names the credential and is not a secret. The check reads the database in one statement. When it cannot, it answers 503 `session_check_unavailable`, which says nothing about the session: the browser keeps its cookie.

For a call of an edge function, the gateway asks with `"access_token": true`. The answer then also holds an access token of 5 minutes at most, which never outlives the session. The function calls the API with it as the user, and never sees the credential. Like any access token, it lasts until it expires, even if the session ends before.

### Realtime

The page connects to realtime itself. The application's server gives it the token of `POST /realtime-token`: an access token of 5 minutes at most, with the audience `baseveo-realtime`, that every other service refuses. It names the credential of the request in `credential_id`.

`auth.open_credentials(uuid[])` returns which of these credentials are still accepted, so that realtime closes the connections of the others: signed out, banned, deleted, expired, or replaced by a password change or a second factor. The inactivity limit is not part of it, since asking for a token is a use of the session. Only `baseveo_realtime`, the login of realtime in `baseveo-infra`, may run it, and it has no other right in the `auth` schema than to name it. That login acts as `baseveo_platform` by default: realtime calls the function after `SET ROLE NONE`. A database where the role is created after auth's migrations needs `GRANT USAGE ON SCHEMA auth` and `GRANT EXECUTE ON FUNCTION auth.open_credentials(uuid[])` to it.

## Revocation

A sign-out, a ban, a deletion and a password change are written to PostgreSQL before they are answered.

- **Sessions of server-rendered applications**: every check that starts afterwards refuses them. A request already checked finishes.
- **Sessions with tokens**: the refresh token stops at once, and an access token already issued lasts until it expires (`ACCESS_TOKEN_LIFETIME`).
- **Sign-ins under way**: a change that ends several sessions of a user (password, ban, deletion, sign-out of `others` or `global`) also refuses the sign-ins that had read the user before it, with 400 `invalid_grant`, reason `session_revoked`. Otherwise someone signing in with the old password at that moment would keep a session.

An account change by `service_role` and the end of the sessions are one transaction.

## Metadata in policies

`user_metadata`, which the user writes, and `app_metadata`, which only `service_role` writes, are also claims of the access token. A change only shows up there when the session is refreshed. `app_metadata` contains `provider` (first sign-in method: `email`, `google`, `github`, `apple`, `microsoft`, the name of an OpenID Connect provider) and `providers` (all those used), maintained by the service. RLS policies read both through `baseveo.user_metadata()` and `baseveo.app_metadata()`. Only `app_metadata` is suitable for access decisions. They also read all claims through `baseveo.jwt()`, the session's level through `baseveo.aal()` and anonymity through `baseveo.is_anonymous()`: `USING (baseveo.aal() = 'aal2')` requires a second factor.

An access token never exceeds 7,936 bytes, so that the `Authorization` line fits in nginx's default 8 KB header buffer: the hybrid signature alone takes about 4.5 KB, which is why `user_metadata` is capped at 1 KiB and `app_metadata` at 512 bytes. A unit test builds the largest possible token and fails past the budget. Larger data belongs in a table of its own, read under RLS. Metadata stored above these caps before they existed is kept and returned, but the next write to that object must bring it under its cap.

## Cleanup

The service deletes the rows it no longer needs at startup, then every hour:

- refresh tokens, email links and codes, OAuth states and codes, and second factor challenges that expired or were used more than 24 hours ago. Until then, a late request still gets its precise reason (`link_used`, `link_expired`, `refresh_token_reused`, `refresh_token_expired`); after, it gets `unknown_link` or `unknown_refresh_token`;
- what became of each email, 24 hours after it was sent or given up, or after its link expired;
- sessions revoked more than 24 hours ago, and sessions whose refresh tokens have all been deleted. Those of server-rendered applications have no refresh token: they are deleted 24 hours after their end, `SSR_SESSION_LIFETIME`;
- accounts that never confirmed their address nor signed in, only when `UNCONFIRMED_USER_RETENTION` is set (for example `168h`, 7 days): created more than that long ago and without a link still valid, so that an address used for a sign-up its owner never confirmed, or for an invitation never accepted, becomes free again. By default the service keeps them, since deleting accounts is the operator's choice; `GET /admin/users` lists them. Anonymous and soft-deleted users stay. An account that a table of the application references without `ON DELETE CASCADE` is kept, with a warning in the logs.

Each run logs how many rows it deleted. A failed run is logged and tried again an hour later.

## Errors

Error format: `{"error", "message"}`, plus optional fields that only appear when they have a value: `reason` (precise case), `parameter` (body field or URL parameter involved, or `body`), `position` (character of the JSON body where parsing failed, starting at 1), `expected` (accepted values) and `suggestion` (closest accepted value).

| `error` | `reason` |
| --- | --- |
| `invalid_request` | `invalid_json`, `unknown_field`, `invalid_field_type`, `body_too_large` (status 413, over 1 MiB), `unknown_link_type`, `invalid_field_combination`, `invalid_code_challenge`, `invalid_integer`, `empty_update`, `metadata_too_large`, `reserved_metadata_key`, `unknown_scope`, `invalid_duration`, `invalid_boolean`, `unknown_factor_type`, `friendly_name_too_long`, `missing_application_key` |
| `mfa_verification_failed` | `unknown_challenge` (unknown challenge, or one from another factor or another session), `challenge_expired`, `challenge_used`, `too_many_attempts`, `invalid_code` (wrong code or one already accepted, TOTP or recovery code) |
| `rate_limited` | `email_sent_recently`, `too_many_code_attempts` (see "Emails"), `too_many_factor_attempts` (see "Second factor"), `too_many_sign_in_attempts` (below); status 429, with `Retry-After` |
| `invalid_grant` | `invalid_credentials` (unknown email or wrong password, without distinction), `unknown_refresh_token`, `refresh_token_expired`, `refresh_token_reused` (the session is then closed), `session_revoked` (also for a sign-in under way, see "Revocation"), `invalid_auth_code`, `code_verifier_mismatch`, `user_not_found` (account deleted between the OAuth code and its exchange) |
| `invalid_link` | `unknown_link` (unknown link or one replaced by a more recent email), `link_used`, `link_expired`, `invalid_code` (wrong, expired or exhausted code, or unknown address, without distinction) |
| `weak_password` | `password_too_short` (fewer than `PASSWORD_MIN_LENGTH` characters, 15 by default), `password_too_long` (more than 256 bytes), `password_too_common` (in the embedded list of leaked passwords), `password_contains_email` (contains the address, or the part before `@` from 4 characters) |
| `invalid_token` | `missing_token`, `invalid_token`, `token_expired` (refresh the session), `user_not_found` (account deleted since), `session_revoked` (session closed during a factor verification) |
| `invalid_session` | status 401, for a server-rendered application only: `unknown_session` (no session, an unknown credential, or one of another application), `session_expired`, `session_revoked` (signed out, or user banned or deleted), `session_replaced` (the session has a newer credential) |
| `not_found` | `unknown_route` |

Password rules follow NIST SP 800-63B: length first, no composition rules. The minimum length is 15 characters by default, what NIST asks of a password that is the only factor; `PASSWORD_MIN_LENGTH` lowers it to 8 at least, NIST's minimum for a password used with a second factor, for applications that cannot impose 15 characters. The list of common passwords is embedded (`internal/password/common_passwords.txt.gz`, about 477,000 entries, decompressed on the first check): no password, nor any part of its hash, leaves the service. It comes from SecLists' "1 million" list (MIT license, see `common_passwords.LICENSE`), reduced to entries of 8 characters or more, in lowercase; the comparison ignores case.

Other values of `error`, without `reason`: `invalid_email`, `email_taken`, `reauthentication_needed` (401), `reauthentication_not_valid`, `unsupported_grant_type`, `unsupported_provider`, `invalid_redirect`, `invalid_state`, `email_not_confirmed`, `email_disabled`, `email_queue_full` (503, with `Retry-After`, see "Email delivery"), `links_disabled`, `user_banned` (status 403), `mfa_disabled` (503), `insufficient_aal` (403), `anonymous_user`, `anonymous_sign_in_disabled` (403), `signup_disabled` (403, from `POST /signup` with `SIGNUP_ENABLED=false`), `factor_not_found` (404), `factor_name_taken` (409), `too_many_factors` (422), `no_verified_factor` (422), `method_not_allowed` (with the `Allow` header), `missing_identity`, `session_check_unavailable` (503), `forbidden`, `user_not_found` and `internal_error`.

A reason is only precise if it reveals nothing about other accounts: a link, a refresh token or an authorization code are random secrets that only their holder can present, whereas an address and a six-digit code can be guessed. The one exception is `too_many_code_attempts`: it tells that someone has been guessing codes, but only to a caller who already knows the address and sends codes for it.

Password sign-in accepts at most 10 failures for one address over any 15 minutes, counted by address whether or not it has an account: beyond that, `POST /token?grant_type=password` answers 429 `rate_limited`, reason `too_many_sign_in_attempts`, with `Retry-After` set to when the oldest failure leaves the window, even for the right password. The answer is the same for an address without an account, so it reveals none. Refused attempts do not count, and the right password clears the count. Other ways to sign in, such as a link by email, keep working meanwhile. The gateway limits each client address too; this limit also slows guesses spread over many addresses.

## Emails

When `SMTP_HOST` is set, sign-up sends a confirmation email, `POST /recover` a reset email and `POST /otp` a sign-in email. Without it, `POST /resend`, `POST /recover` and `POST /otp` answer 503 `email_disabled`.

Each email carries a link and a 6-digit code. The link opens `SITE_URL` with the `type` (`signup`, `recovery`, `magiclink`, `email_change` or `invite`) and `token` parameters; the application's page immediately calls `POST /verify` with these two values, removes the token from the URL and keeps the session it receives. The code is for when the link would open elsewhere, for example in a mobile application: it sends it to `POST /verify` with the type and the address. For a reset, the application then asks for the new password and sends it to `PUT /user`.

Every request that sends or generates a link (`POST /signup`, `/resend`, `/recover`, `/otp`, `PUT /user` with `email`, `POST /invite`, `POST /admin/generate_link`) accepts an optional `redirect_to`: the link then opens this page instead of `SITE_URL`, with `type` and `token` added to its own query parameters. It follows the OAuth rule: the origin of `SITE_URL` or of one of the web addresses of `ADDITIONAL_REDIRECT_URLS`. Any other address answers 400 `invalid_redirect` (`parameter` `redirect_to`) before anything else, so the answer does not depend on which accounts exist.

Unlike OAuth, email links only open web addresses: an application address (`myapp://…`) answers 400 `invalid_redirect` with reason `redirect_not_web`, even when it is listed. Any application can claim a scheme, and a link token has no PKCE verifier to keep it useless to the wrong one. A mobile application uses a universal link (iOS) or an app link (Android) instead: an https address on its domain, which the operating system only gives to the application that proves it owns the domain. List that origin in `ADDITIONAL_REDIRECT_URLS`.

The link and the code of the same email can only be used once between them; they expire after 24 h (confirmation, email change, invitation) or 1 h (reset, sign-in), and requesting new ones invalidates the previous ones. A code stops working after 5 wrong attempts. An account accepts at most 20 failed codes over any 24 hours, all types together: beyond that, `POST /verify` with a code answers 429 `rate_limited`, reason `too_many_code_attempts`, with `Retry-After` set to when the oldest failure leaves the window, even for a correct code, which would otherwise tell which guess was right. Codes refused this way do not count, and a successful code does not reset the count. Links keep working: the user signs in with the link of the same email. An account receives at most one email per minute and per purpose. Using a link or a code confirms the address.

`POST /otp` creates an account without a password for an unknown address, unless `"create_user": false`. A password sign-in to such an account fails like a wrong password; the user can choose one through `PUT /user`.

When a still unconfirmed account is confirmed by a sign-in or reset email, rather than by its sign-up email, its password is erased and its sessions are revoked: someone who registered another person's address thus loses access.

When SMTP is configured, confirmation is mandatory unless `EMAIL_CONFIRMATION_REQUIRED=false`: sign-up returns no session and a password sign-in to an unconfirmed account answers `email_not_confirmed`. Sign-up answers 202 with the same body whether the address is new or already taken, so accounts are not revealed; for a taken address that is not confirmed yet, a new confirmation email goes out, and a confirmed account receives nothing. Accounts created through `POST /admin/users` are confirmed automatically.

Without mandatory confirmation, either because SMTP is not configured or because `EMAIL_CONFIRMATION_REQUIRED=false`, `POST /signup` answers 409 `email_taken` to an address that is already registered, and the service logs a warning at startup. An identical response in both cases is impossible: a successful sign-up opens a session, which cannot be handed out for an existing account, and without an email nothing else can tell the owner of the address apart from someone else. GoTrue does the same. The gateway's rate limit then only slows enumeration; set up SMTP and keep confirmation mandatory in production.

### Email delivery

A successful response means the email is stored in the database (`auth.email_deliveries`), not that it has arrived. Each instance then sends the waiting emails over at most `EMAIL_CONCURRENCY` connections at once:

| Outcome of an attempt | What happens |
| --- | --- |
| The server takes the email | `sent` |
| The server cannot be reached, refuses the credentials, does not offer STARTTLS, or answers 4xx | Tried again after 10 s, 30 s, 1 min, 2 min, 5 min, 15 min, then every 30 min, until the link of the email expires: `expired` |
| The server refuses the sender, the recipient or the content (5xx) | `failed`, not tried again |
| The whole email was handed over but the reply was lost, or the service was killed meanwhile | Tried once more, with the same `Message-ID`; if that outcome is lost too, `uncertain` |

**An email can therefore arrive twice**, with the same link: when the server's last reply is lost, nothing tells whether it took the email. An email whose link was used, replaced by a newer one, cancelled or expired is never sent, nor is the email of a deleted account. A notice, which has no link, is worth sending for 24 hours.

**Full queue.** Once `EMAIL_QUEUE_LIMIT` emails are waiting, all instances together, requests that send one answer 503 `email_queue_full` with `Retry-After`, for any address, before anything is looked up or changed: the answer reveals no account, and earlier links keep working. Concurrent requests can go slightly beyond the limit. Sign-up goes on without its email when confirmation is not mandatory; `POST /resend` sends it later.

**Restart.** On shutdown the service starts no new attempt, gives those in progress 5 seconds, and leaves the rest in the database for the next start. An attempt whose process was killed is taken again 2 minutes later.

**Confidentiality.** The recipient, subject and content are encrypted (AES-256-GCM) with a key derived from `JWT_SIGNING_KEY`, and erased as soon as the email is sent or given up. After a change of `JWT_SIGNING_KEY`, the few emails still waiting under the old key are not sent, and their users ask for a new one; to avoid it, wait until `auth emails status` shows nothing waiting. The rest of the row (account ID, kind, status, dates, reason) is deleted after 24 hours, see "Cleanup". Logs name an email by its ID and kind, with a reason such as `smtp_recipient: reply 550`, never by its recipient, subject or content.

**Watching it.** `auth emails status` counts the emails by status and gives the age of the oldest one waiting. In the logs, alert on:

- `emails are waiting`: logged every minute while the oldest email has waited for more than 5 minutes, or the queue is 80% full. The mail server is unavailable or too slow: see the reasons of `email not sent yet`, and raise `EMAIL_CONCURRENCY` if the server accepts more connections;
- `email not sent`: a refusal, or an outcome lost twice;
- `emails ended without being sent`: links expired before the server took their email.

Nothing needs to be done once the server is back: the waiting emails go out by themselves, at their next attempt.

### Email templates

Emails are in plain text and in English by default. To change them, point `EMAIL_TEMPLATES_DIR` at a directory holding, for each email to change, up to three files:

- `<kind>.subject.txt`: the subject, on one line;
- `<kind>.txt`: the plain-text content;
- `<kind>.html`: optional, an HTML version, sent along with the text (`multipart/alternative`); it requires `<kind>.txt`, which mail clients that do not show HTML display instead.

`<kind>` is `confirmation` (sign-up), `recovery` (`POST /recover`), `magic_link` (`POST /otp`), `email_change` (sent to the new address), `invite` (`POST /invite`), `email_change_notice` (sent to the current address during an email change without secure email change, without a link), `reauthentication` (`POST /reauthenticate`, with a code and without a link) or `email_change_current` (sent to the current address during a secure email change, which it confirms too). A missing file keeps the built-in one, which [`internal/emailtemplate/defaults`](internal/emailtemplate/defaults) holds and which can be copied as a starting point.

Files are Go templates ([`text/template`](https://pkg.go.dev/text/template) for the subject and text, [`html/template`](https://pkg.go.dev/html/template) for HTML, which escapes what it inserts). They can show:

| Value | Content |
| --- | --- |
| `{{.Link}}` | Link that opens `SITE_URL`, or the request's `redirect_to`, with the token; empty in `email_change_notice` and `reauthentication` |
| `{{.Code}}` | 6-digit code; empty in `email_change_notice` |
| `{{.Email}}` | Address of the account; for `email_change`, the current address (empty for an anonymous user) |
| `{{.NewEmail}}` | Requested address, in `email_change`, `email_change_current` and `email_change_notice` |
| `{{.SiteURL}}` | `SITE_URL` |

The service checks the templates at startup and refuses to start on an unknown file name, a syntax error, an unknown value, an empty subject or one on several lines, or an email with a link whose text shows neither `{{.Link}}` nor `{{.Code}}`. Names starting with a dot are ignored. `user_metadata` is not available: a stranger could otherwise write the text of an email sent to someone else's address.

With Docker Compose, mount the directory read-only into the container and set the variable:

```yaml
  auth:
    environment:
      EMAIL_TEMPLATES_DIR: /etc/baseveo/email-templates
    volumes:
      - ./email-templates:/etc/baseveo/email-templates:ro
```

## OAuth

Sign-in with Google, GitHub, Apple, Microsoft or any OpenID Connect provider, using "authorization code" with PKCE and only that: no token goes through a URL.

1. The application draws a random `code_verifier` (43 to 128 characters), computes `code_challenge`, the SHA-256 of the verifier in base64url without `=`, and sends the browser to `GET /auth/v1/authorize?provider=github&redirect_to=…&code_challenge=…&code_challenge_method=S256`.
2. After signing in at the provider, the browser comes back to `redirect_to?code=…`.
3. The application exchanges this code and its `code_verifier` for a session through `POST /auth/v1/token?grant_type=pkce`.

`redirect_to` must have the origin of `SITE_URL` or of one of the web addresses of `ADDITIONAL_REDIRECT_URLS`, or start with one of its application addresses; if absent, it defaults to `SITE_URL`. The flow state lasts 10 minutes, the code 5 minutes; each can only be used once, and a wrong `code_verifier` burns the code.

### Mobile and desktop applications

A native application gets the code back on its own scheme (RFC 8252): list its address in `ADDITIONAL_REDIRECT_URLS`, such as `myapp://auth/callback` or `com.example.app:/oauth` (the reverse domain form, which other applications are less likely to claim). It opens `/auth/v1/authorize?…&redirect_to=myapp://auth/callback` in the system browser (`ASWebAuthenticationSession`, Custom Tabs), receives `myapp://auth/callback?code=…`, and exchanges the code as above.

- `redirect_to` must start with an allowed application address: `myapp://auth/callback` allows `myapp://auth/callback/done`, not `myapp://other`. `myapp://` alone allows the whole scheme.
- Another application on the device can register the same scheme and receive the code. PKCE, which Baseveo requires, makes that code useless without the verifier, which stays in the application.
- Schemes that a browser runs or hands to other software (`javascript`, `data`, `file`, `blob`, `intent`, `mailto`…) are refused at startup.

### OpenID Connect providers

Any OpenID Connect provider (Keycloak, Authentik, Okta, Auth0, Zitadel, Dex, an enterprise identity provider…) is configured by its issuer: list the names chosen for them in `OAUTH_OIDC_PROVIDERS`, then give each one `OAUTH_<NAME>_ISSUER`, `OAUTH_<NAME>_CLIENT_ID` and `OAUTH_<NAME>_CLIENT_SECRET`. For example, with `OAUTH_OIDC_PROVIDERS=acme`, `OAUTH_ACME_ISSUER=https://idp.example.com/realms/acme` and the client registered at the provider with `PUBLIC_URL/auth/v1/callback` as redirect URI, the application sends the browser to `/auth/v1/authorize?provider=acme&…`.

- The service reads `ISSUER/.well-known/openid-configuration` at the first sign-in, not at startup, so it starts while the provider is down. The document must name the same issuer, and its endpoints must be https. It is read again every hour; if the provider does not answer, the previous document stays in use.
- The account comes from the ID token, whose signature is checked against the provider's keys (`jwks_uri`): RSA (RS*, PS*, 2048 bits at least), ECDSA (ES256, ES384, ES512) or Ed25519; never `none` or HMAC. The service also checks the issuer, the audience (the client ID), the authorized party, the expiry, the issue time (one minute of leeway) and the nonce of this sign-in. A key ID it does not know makes it read the keys again, at most once a minute, so key rotations need no restart.
- `sub` identifies the account at the provider. The address and `email_verified` come from the ID token, or from the userinfo endpoint when the ID token has no address. As for the other providers, only an address marked as verified can reach an existing account. The provider's `email_verified` is trusted as given: configure only a provider that verifies the addresses it vouches for, since its flag decides whether a sign-in joins an existing account with the same address.
- The client authenticates with `client_secret_basic`, or with `client_secret_post` when the provider supports only that.
- A provider's identities are stored under its name: renaming it in `OAUTH_OIDC_PROVIDERS` unlinks the accounts that signed in with it.

### Microsoft

Work, school and personal Microsoft accounts, through the Microsoft identity platform (Entra ID). Register an application in the Entra admin center with `PUBLIC_URL/auth/v1/callback` as web redirect URI, then set `OAUTH_MICROSOFT_CLIENT_ID`, `OAUTH_MICROSOFT_CLIENT_SECRET` and, to restrict who signs in, `OAUTH_MICROSOFT_TENANT` (`common` by default).

- With `common` and `organizations`, the ID token's issuer depends on the account's tenant: it must be `https://login.microsoftonline.com/<tid>/v2.0`, with the token's own `tid`. `organizations` refuses personal accounts; a tenant ID or domain accepts only that tenant.
- Microsoft does not say whether an address is verified, and a work or school tenant can give its users any address, even one it does not own. The address is therefore trusted only for a personal account, or when the optional `xms_edov` claim says that the tenant owns the address's domain. Add `xms_edov` to the ID token in the application's "Token configuration"; without it, a work or school account that is not linked yet comes back with `error=email_not_verified`, as for any provider that does not vouch for the address.

### Apple

Sign in with Apple, on the web. In the Apple Developer account, create a Services ID with `PUBLIC_URL/auth/v1/callback` as return URL, and a Sign in with Apple key. Then set `OAUTH_APPLE_CLIENT_ID` (the Services ID), `OAUTH_APPLE_TEAM_ID`, `OAUTH_APPLE_KEY_ID` and `OAUTH_APPLE_PRIVATE_KEY` (the content of the `.p8` file).

- The client secret is a JWT signed with this key, made for each sign-in and valid for 5 minutes: there is no secret to renew.
- Apple sends the browser back with a form POST, which the gateway lets through without an API key.
- Apple gives the user's name only at the first sign-in, and outside the ID token: the service stores it as `user_metadata.full_name` when it creates the account. Later sign-ins, and accounts that already existed, do not change it.
- The address can be a private relay (`…@privaterelay.appleid.com`); Apple marks it as verified.
- Apple does not document PKCE: the service does not send it to Apple, and relies on the nonce and on the client secret. The application's own PKCE towards Baseveo does not change.

The other providers that give a name (`name` claim of Microsoft and OpenID Connect providers) store it the same way, as `full_name`.

On first sign-in, an existing account with the same address receives the provider's identity, provided the provider has verified the address; otherwise the browser comes back with `error=email_not_verified`. An unknown address gives an account without a password, already confirmed, unless `SIGNUP_ENABLED=false`: the browser then comes back with `error=signup_disabled`. An unconfirmed account loses its password and its sessions, as with a magic link. Other errors come back as `error=access_denied` (refused at the provider) or `error=server_error` (details in the service's logs).

## Readiness

`GET /readyz` says whether the service can serve requests now, where `/healthz` only says that its process runs. It answers 200, or 503 when the database does not answer: `{"service":"auth","status":"unavailable","version":"v1.2.3","checks":{"database":"unavailable"}}`. The reason is in the service's log (`not ready`, then `ready again`), never in the answer. The service recovers by itself: restarting it would not help. The checks last 2 seconds at most, and nothing listens before the migrations are applied. In the image, `/auth healthcheck` asks for it and exits with 1 when the service is not ready. The SMTP server is not checked: emails wait for it in their queue.

## Configuration

| Variable | Default | Role |
| --- | --- | --- |
| `DATABASE_URL` | required | Postgres; the service creates and migrates the `auth` schema at startup |
| `GATEWAY_SECRET` | required | The service's own secret, which the gateway sends in `X-Baseveo-Gateway-Secret`; at least 32 bytes. Without it, every route except `/healthz` and `/readyz` answers 401 |
| `JWT_SIGNING_KEY` | required | Private key that signs access tokens; only this service holds it. `auth generate-signing-key` creates one |
| `JWT_PUBLIC_KEYS` | empty | Other public keys still accepted, comma-separated, for example the old key during a rotation |
| `JWT_ISSUER` | `baseveo-auth` | `iss` claim |
| `ACCESS_TOKEN_LIFETIME` | `15m` | Access token lifetime |
| `REFRESH_TOKEN_LIFETIME` | `720h` | Refresh token lifetime |
| `SSR_SESSION_INACTIVITY` | `168h` | How long a session of a server-rendered application lasts without a request; at least `10m`, at most `SSR_SESSION_LIFETIME` |
| `SSR_SESSION_LIFETIME` | `720h` | How long such a session lasts in any case. A change applies to new sessions |
| `SMTP_HOST` | empty: emails disabled | SMTP server |
| `SMTP_PORT` | `587` | `465` for TLS from the start of the connection; otherwise STARTTLS, which the server must offer (see `SMTP_REQUIRE_TLS`) |
| `SMTP_REQUIRE_TLS` | `true` | `true` refuses to send to a server that does not offer STARTTLS on a port other than 465: the email waits and is tried again (see "Email delivery"), and the failure is logged with the reason `starttls_not_offered`. `false` sends in clear to such a server, only for a local test server such as Mailpit (see "Running"); the service logs a warning at startup when `SMTP_HOST` is then neither `localhost` nor a loopback address |
| `SMTP_USERNAME`, `SMTP_PASSWORD` | empty | SMTP credentials, only sent over an encrypted connection (or to localhost) |
| `SMTP_SENDER` | required with `SMTP_HOST` | Sender, for example `Baseveo <no-reply@example.com>` |
| `SITE_URL` | required with `SMTP_HOST` or an OAuth provider | Application page opened by links, and default return after OAuth, in http or https |
| `ADDITIONAL_REDIRECT_URLS` | empty | Other addresses OAuth can return to, comma-separated: web origins (for example `http://localhost:3000`), which email links can also open, and native application addresses (for example `myapp://auth/callback`) |
| `PUBLIC_URL` | required with an OAuth provider | Public address of the gateway; register `PUBLIC_URL/auth/v1/callback` with each provider |
| `OAUTH_GOOGLE_CLIENT_ID`, `OAUTH_GOOGLE_CLIENT_SECRET` | empty | Enables Google sign-in |
| `OAUTH_GITHUB_CLIENT_ID`, `OAUTH_GITHUB_CLIENT_SECRET` | empty | Enables GitHub sign-in |
| `OAUTH_MICROSOFT_CLIENT_ID`, `OAUTH_MICROSOFT_CLIENT_SECRET` | empty | Enables Microsoft sign-in |
| `OAUTH_MICROSOFT_TENANT` | `common` | `common`, `organizations` (work and school accounts), `consumers` (personal accounts), or one tenant's ID or domain |
| `OAUTH_APPLE_CLIENT_ID`, `OAUTH_APPLE_TEAM_ID`, `OAUTH_APPLE_KEY_ID`, `OAUTH_APPLE_PRIVATE_KEY` | empty | Enables Sign in with Apple: Services ID, team ID, key ID and the content of the `.p8` key file (line breaks may be written `\n`) |
| `OAUTH_OIDC_PROVIDERS` | empty | Names of the OpenID Connect providers, comma-separated: lowercase letters, digits and `_`, 32 characters at most, other than `google`, `github`, `apple`, `microsoft`, `email` and `anonymous` |
| `OAUTH_<NAME>_ISSUER` | required for each OpenID Connect provider | Issuer URL, in https (http only on `localhost`, for development) |
| `OAUTH_<NAME>_CLIENT_ID`, `OAUTH_<NAME>_CLIENT_SECRET` | required for each OpenID Connect provider | Baseveo's client at the provider |
| `OAUTH_<NAME>_SCOPES` | `email` | Scopes requested besides `openid`, separated by commas or spaces |
| `EMAIL_CONFIRMATION_REQUIRED` | `true` with `SMTP_HOST`, `false` without | `true` refuses sign-in until the address is confirmed, and keeps sign-up from revealing accounts; requires `SMTP_HOST`. `false` opens a session at sign-up but answers 409 `email_taken` to a registered address |
| `EMAIL_TEMPLATES_DIR` | empty: built-in templates | Directory of email templates, see "Email templates"; requires `SMTP_HOST` |
| `EMAIL_QUEUE_LIMIT` | `10000` | Emails that may wait, all instances together, before requests that send one answer 503 `email_queue_full`; from 1 to 1000000. See "Email delivery" |
| `EMAIL_CONCURRENCY` | `4` | SMTP connections an instance opens at once, from 1 to 100; stay under what the mail server allows |
| `MFA_ENCRYPTION_KEY` | empty: second factor disabled | Base64 AES-256 key that encrypts TOTP secrets and keys the digests of recovery codes, the key `legacy`; `auth generate-mfa-key` creates one. Keep it outside the database, and do not lose it |
| `MFA_ENCRYPTION_KEYS` | empty | Other MFA keys, as `ID:key` separated by commas or new lines; an ID has 1 to 32 lowercase letters, digits, `-` or `_`. See "Rotating the MFA key" |
| `MFA_ENCRYPTION_KEYS_FILE` | empty | File holding the value of `MFA_ENCRYPTION_KEYS`, for a secrets manager or a Docker secret; not with `MFA_ENCRYPTION_KEYS` |
| `MFA_ENCRYPTION_KEY_ID` | the only key | ID of the key that encrypts; required with more than one key |
| `SIGNUP_ENABLED` | `true` | `false` for an application open by invitation only: `POST /signup` answers 403 `signup_disabled`, and email codes and OAuth sign-in reach existing accounts only (an unknown address gets no email, and OAuth comes back with `error=signup_disabled`). `POST /invite` and `POST /admin/users` still create users |
| `ANONYMOUS_SIGN_IN_ENABLED` | `false` | `true` opens `POST /anonymous`; needs `SIGNUP_ENABLED=true` |
| `UNCONFIRMED_USER_RETENTION` | `0`: kept | How long an account that never confirmed its address nor signed in is kept, see "Cleanup"; at least `24h`, for example `168h` |
| `SECURE_EMAIL_CHANGE_ENABLED` | `true` | Both the current and the new address confirm an email change; `false` lets the new address confirm it alone, with a notice to the current one. See "Profile" |
| `PASSWORD_MIN_LENGTH` | `15` | Fewest characters a password may have, from 8 to 64. Below 15, NIST SP 800-63B expects a second factor; `GET /settings` returns the value so that sign-up forms can show it |
| `PORT` | `8001` | Listening port |

## Running

```bash
make build && ./bin/auth generate-signing-key
```

The command prints `JWT_SIGNING_KEY`, to give to this service, and `JWT_PUBLIC_KEYS`, to give to the gateway and realtime. `./bin/auth generate-mfa-key` likewise prints an `MFA_ENCRYPTION_KEY`. Then:

```bash
DATABASE_URL=postgres://... JWT_SIGNING_KEY=... GATEWAY_SECRET=... ./bin/auth
```

For development, Mailpit catches the emails and shows them at `http://localhost:8025`. It does not offer STARTTLS, so TLS must be turned off by name:

```bash
docker run -d --rm --name mailpit -p 127.0.0.1:1025:1025 -p 127.0.0.1:8025:8025 axllent/mailpit
SMTP_HOST=localhost SMTP_PORT=1025 SMTP_REQUIRE_TLS=false SMTP_SENDER='Baseveo <no-reply@localhost>' SITE_URL=http://localhost:3000 DATABASE_URL=postgres://... JWT_SIGNING_KEY=... GATEWAY_SECRET=... ./bin/auth
```

To change keys without downtime: add the new public key to the gateway's and realtime's `JWT_PUBLIC_KEYS`; give this service the new `JWT_SIGNING_KEY`, with the old public key in `JWT_PUBLIC_KEYS`; remove the old public key everywhere one access token lifetime later (15 minutes by default).

## Checking

The `e2e` workflow tests the proposed merge on internal pull requests (except Dependabot) and can also run manually. It builds this checkout with the other stack components and runs the [SDK end-to-end suite](https://github.com/Baseveo/baseveo-js#end-to-end-tests-from-source). The job summary lists the exact revisions.

```bash
make check
```

Runs golangci-lint, the unit tests (with the race detector) then the build.

Integration tests, on a throwaway Postgres (they drop the `auth` schema):

```bash
docker run -d --rm --name baseveo-auth-test-db -e POSTGRES_PASSWORD=test -p 127.0.0.1:55460:5432 postgres:18
BASEVEO_AUTH_TEST_DATABASE_URL='postgres://postgres:test@127.0.0.1:55460/postgres?sslmode=disable' make test-integration
docker stop baseveo-auth-test-db
```

## Planned work

What is planned, and the known gaps, are described in the [issues of this repository](https://github.com/Baseveo/baseveo-auth/issues). This README describes only what exists.

## License

Apache-2.0, see `LICENSE`. The image holds the licenses of its dependencies in `/licenses`. Contributions are signed off with `git commit -s` (DCO), see [CONTRIBUTING.md](https://github.com/Baseveo/.github/blob/main/CONTRIBUTING.md).
