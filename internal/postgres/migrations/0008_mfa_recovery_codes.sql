-- Recovery codes: one-time codes that stand in for the second factor of a user who lost its device.
CREATE TABLE auth.mfa_recovery_codes (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id uuid NOT NULL REFERENCES auth.users (id) ON DELETE CASCADE,
    -- HMAC-SHA256 under a key derived from MFA_ENCRYPTION_KEY, never the code itself.
    digest bytea NOT NULL,
    created_at timestamptz NOT NULL,
    used_at timestamptz
);

CREATE UNIQUE INDEX mfa_recovery_codes_user_id_digest_key ON auth.mfa_recovery_codes (user_id, digest);
