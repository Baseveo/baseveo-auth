ALTER TABLE auth.users ADD COLUMN email_confirmed_at timestamptz;

-- Accounts created before email confirmation existed keep signing in.
UPDATE auth.users SET email_confirmed_at = created_at;

-- Links sent by email. Only the SHA-256 of each token is kept, so a database leak gives no usable link.
CREATE TABLE auth.one_time_tokens (
    token_hash bytea PRIMARY KEY,
    user_id uuid NOT NULL REFERENCES auth.users (id) ON DELETE CASCADE,
    purpose text NOT NULL CHECK (purpose IN ('email_confirmation', 'password_recovery')),
    created_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL,
    used_at timestamptz
);

CREATE INDEX one_time_tokens_user_id_purpose_idx ON auth.one_time_tokens (user_id, purpose, created_at);
