-- Decision 0023: second factors, assurance levels of sessions and anonymous users.

-- An anonymous user has no address until they give one; every other user has one.
ALTER TABLE auth.users
    ALTER COLUMN email DROP NOT NULL,
    ADD COLUMN is_anonymous boolean NOT NULL DEFAULT false,
    ADD CONSTRAINT users_email_or_anonymous_check CHECK (email IS NOT NULL OR is_anonymous);

-- Lets the Studio list and purge old anonymous users without scanning every user.
CREATE INDEX users_anonymous_created_at_idx ON auth.users (created_at) WHERE is_anonymous;

ALTER TABLE auth.sessions
    ADD COLUMN aal text NOT NULL DEFAULT 'aal1' CHECK (aal IN ('aal1', 'aal2')),
    -- The amr claim: [{"method": "password", "timestamp": <Unix seconds>}], oldest first.
    ADD COLUMN authentication_methods jsonb NOT NULL DEFAULT '[]';

-- The service draws the ID, since the sealed secret is bound to it.
CREATE TABLE auth.mfa_factors (
    id uuid PRIMARY KEY,
    user_id uuid NOT NULL REFERENCES auth.users (id) ON DELETE CASCADE,
    friendly_name text NOT NULL DEFAULT '',
    factor_type text NOT NULL CHECK (factor_type IN ('totp')),
    status text NOT NULL CHECK (status IN ('unverified', 'verified')),
    -- AES-256-GCM under MFA_ENCRYPTION_KEY, never the secret itself.
    sealed_secret bytea NOT NULL,
    -- The TOTP step of the last code accepted, so that no code works twice.
    last_used_step bigint NOT NULL DEFAULT 0,
    created_at timestamptz NOT NULL,
    updated_at timestamptz NOT NULL
);

CREATE INDEX mfa_factors_user_id_idx ON auth.mfa_factors (user_id);
CREATE UNIQUE INDEX mfa_factors_friendly_name_key ON auth.mfa_factors (user_id, friendly_name) WHERE friendly_name <> '';
CREATE UNIQUE INDEX mfa_factors_unverified_key ON auth.mfa_factors (user_id) WHERE status = 'unverified';

-- A challenge is bound to the session that opened it: only that session can be raised to aal2.
CREATE TABLE auth.mfa_challenges (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    factor_id uuid NOT NULL REFERENCES auth.mfa_factors (id) ON DELETE CASCADE,
    session_id uuid NOT NULL REFERENCES auth.sessions (id) ON DELETE CASCADE,
    created_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL,
    verified_at timestamptz,
    failed_attempts integer NOT NULL DEFAULT 0
);

CREATE INDEX mfa_challenges_factor_id_idx ON auth.mfa_challenges (factor_id);
CREATE INDEX mfa_challenges_session_id_idx ON auth.mfa_challenges (session_id);
