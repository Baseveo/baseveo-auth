-- MFA key rotation: the key each TOTP secret and recovery code was written with, so that a key is
-- retired only once nothing needs it. Rows written before, or by an older instance during a
-- rolling upgrade, used MFA_ENCRYPTION_KEY, the legacy key.
-- The same pattern as MFA_ENCRYPTION_KEYS accepts.
ALTER TABLE auth.mfa_factors ADD COLUMN key_id text NOT NULL DEFAULT 'legacy'
    CHECK (key_id ~ '^[a-z0-9][a-z0-9_-]{0,31}$');
ALTER TABLE auth.mfa_recovery_codes ADD COLUMN key_id text NOT NULL DEFAULT 'legacy'
    CHECK (key_id ~ '^[a-z0-9][a-z0-9_-]{0,31}$');

-- The rotation and the start-up check look rows up by key.
CREATE INDEX mfa_factors_key_id_idx ON auth.mfa_factors (key_id, id);
CREATE INDEX mfa_recovery_codes_key_id_idx ON auth.mfa_recovery_codes (key_id) WHERE used_at IS NULL;
