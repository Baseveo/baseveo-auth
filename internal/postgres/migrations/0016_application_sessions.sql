-- Sessions of server-rendered applications (Baseveo/baseveo-docs#100): the browser holds one
-- opaque credential, checked here on every request, instead of an access and a refresh token.

-- All three are null for a session with tokens.
ALTER TABLE auth.sessions
    -- The application whose server opened the session; no other one can use it.
    ADD COLUMN application text,
    -- Written at most every few minutes, for the inactivity limit.
    ADD COLUMN last_used_at timestamptz,
    -- The end of the session, however active it is.
    ADD COLUMN expires_at timestamptz,
    ADD CONSTRAINT sessions_application_check CHECK (
        (application IS NULL) = (last_used_at IS NULL) AND (application IS NULL) = (expires_at IS NULL)
    );

CREATE INDEX sessions_expires_at_idx ON auth.sessions (expires_at) WHERE expires_at IS NOT NULL;

-- Only the SHA-256 of each credential is kept, so a database leak gives no usable cookie. The
-- level and the fresh proof belong to the credential: after a second factor, the previous one
-- keeps working at its own level until the new one is used.
CREATE TABLE auth.session_credentials (
    -- Not a secret: it names the credential of a request that was already checked.
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    credential_hash bytea NOT NULL UNIQUE,
    session_id uuid NOT NULL REFERENCES auth.sessions (id) ON DELETE CASCADE,
    aal text NOT NULL CHECK (aal IN ('aal1', 'aal2')),
    authentication_methods jsonb NOT NULL,
    reauthenticated_at timestamptz,
    created_at timestamptz NOT NULL,
    -- Null while the credential waits for its first use, which replaces the previous one.
    first_used_at timestamptz,
    replaced_at timestamptz
);

CREATE INDEX session_credentials_session_id_idx ON auth.session_credentials (session_id);
-- A session has at most one credential in use and one waiting.
CREATE UNIQUE INDEX session_credentials_in_use_key ON auth.session_credentials (session_id)
    WHERE replaced_at IS NULL AND first_used_at IS NOT NULL;
CREATE UNIQUE INDEX session_credentials_waiting_key ON auth.session_credentials (session_id)
    WHERE replaced_at IS NULL AND first_used_at IS NULL;
