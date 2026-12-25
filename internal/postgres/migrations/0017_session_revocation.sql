-- Revocation that no sign-in under way escapes, and the status of credentials for realtime
-- (Baseveo/baseveo-docs#100).

-- Raised by each change that ends sessions of the user together: password, ban, deletion, or
-- sign-out of the others or of all. A sign-in opens its session only while this is still what it
-- read with the user, so that it cannot open one just after they were ended.
ALTER TABLE auth.users ADD COLUMN session_epoch bigint NOT NULL DEFAULT 0;

-- Which of these credentials the check of a request would still accept: their session is open and
-- no newer one replaced them, as a password change does. The caller learns nothing about the
-- others, whether they ended or never existed.
--
-- The inactivity limit is not read here, since it is a setting of the service. It cannot be
-- reached during the life of a realtime token: asking for one is a use of the session.
CREATE FUNCTION auth.open_credentials(credential_ids uuid[]) RETURNS SETOF uuid
    LANGUAGE sql STABLE SECURITY DEFINER
    SET search_path = pg_catalog, pg_temp
    AS $$
        SELECT credential.id
        FROM auth.session_credentials AS credential
        JOIN auth.sessions AS session ON session.id = credential.session_id
        JOIN auth.users AS users ON users.id = session.user_id
        WHERE credential.id = ANY (credential_ids)
          AND credential.replaced_at IS NULL
          AND session.revoked_at IS NULL
          AND session.expires_at > statement_timestamp()
          AND users.deleted_at IS NULL
          AND (users.banned_until IS NULL OR users.banned_until <= statement_timestamp())
    $$;

REVOKE ALL ON FUNCTION auth.open_credentials(uuid[]) FROM PUBLIC;

-- baseveo-infra creates this role before the service starts. USAGE lets it name the function; it
-- gets no right on any table of the schema.
DO $$
BEGIN
    IF EXISTS (SELECT FROM pg_catalog.pg_roles WHERE rolname = 'baseveo_realtime') THEN
        GRANT USAGE ON SCHEMA auth TO baseveo_realtime;
        GRANT EXECUTE ON FUNCTION auth.open_credentials(uuid[]) TO baseveo_realtime;
    END IF;
END
$$;
