-- Accounts at OAuth providers linked to a user. A provider account belongs to one user only.
CREATE TABLE auth.identities (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id uuid NOT NULL REFERENCES auth.users (id) ON DELETE CASCADE,
    provider text NOT NULL,
    provider_user_id text NOT NULL,
    email text NOT NULL,
    created_at timestamptz NOT NULL,
    last_sign_in_at timestamptz NOT NULL,
    UNIQUE (provider, provider_user_id)
);

CREATE INDEX identities_user_id_idx ON auth.identities (user_id);

-- OAuth sign-ins waiting for the provider's redirect. Only the SHA-256 of the state is kept.
CREATE TABLE auth.oauth_flows (
    state_hash bytea PRIMARY KEY,
    provider text NOT NULL,
    redirect_to text NOT NULL,
    -- The application's PKCE challenge, checked when it exchanges the authorization code.
    code_challenge text NOT NULL,
    -- Our own PKCE verifier towards the provider, sent with the provider's code.
    provider_code_verifier text NOT NULL,
    created_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL
);

-- Authorization codes handed to the application after an OAuth sign-in, stored as SHA-256.
CREATE TABLE auth.oauth_codes (
    code_hash bytea PRIMARY KEY,
    user_id uuid NOT NULL REFERENCES auth.users (id) ON DELETE CASCADE,
    code_challenge text NOT NULL,
    created_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL,
    used_at timestamptz
);
