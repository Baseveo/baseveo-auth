-- Decision 0018: metadata, sign-in times, bans, soft deletion and pending email changes.
ALTER TABLE auth.users
    -- Written by the user, through sign-up and PUT /user.
    ADD COLUMN user_metadata jsonb NOT NULL DEFAULT '{}',
    -- Written by service_role only; the service keeps provider and providers in it.
    ADD COLUMN app_metadata jsonb NOT NULL DEFAULT '{}',
    ADD COLUMN last_sign_in_at timestamptz,
    ADD COLUMN banned_until timestamptz,
    ADD COLUMN deleted_at timestamptz,
    -- The address a pending email change goes to, shown to the user; the link carries its own copy.
    ADD COLUMN new_email text;

-- The address an email_change link confirms. Keeping it with the token means a newer request
-- can never be confirmed by an older link.
ALTER TABLE auth.one_time_tokens ADD COLUMN email text;

ALTER TABLE auth.one_time_tokens DROP CONSTRAINT one_time_tokens_purpose_check;
ALTER TABLE auth.one_time_tokens ADD CONSTRAINT one_time_tokens_purpose_check
    CHECK (purpose IN ('email_confirmation', 'password_recovery', 'magic_link', 'email_change', 'invite'));

-- Existing accounts get the providers they have used: email when they have a password or no
-- OAuth identity, then each OAuth provider, in the order they were first used.
WITH used AS (
    SELECT users.id, 'email' AS provider, users.created_at AS since
    FROM auth.users
    WHERE users.password_hash IS NOT NULL
       OR NOT EXISTS (SELECT FROM auth.identities WHERE identities.user_id = users.id)
    UNION ALL
    SELECT user_id, provider, min(created_at)
    FROM auth.identities
    GROUP BY user_id, provider
), providers AS (
    SELECT id, array_agg(provider ORDER BY since, provider) AS names
    FROM used
    GROUP BY id
)
UPDATE auth.users
SET app_metadata = jsonb_build_object('provider', providers.names[1], 'providers', to_jsonb(providers.names))
FROM providers
WHERE providers.id = users.id;
