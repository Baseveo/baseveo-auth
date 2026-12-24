-- Emails waiting to be sent, and for a day what became of them. The content (recipient, subject,
-- link and code) is sealed with a key derived from JWT_SIGNING_KEY, and erased as soon as the
-- delivery is over.
CREATE TABLE auth.email_deliveries (
    id text PRIMARY KEY,
    user_id uuid NOT NULL REFERENCES auth.users (id) ON DELETE CASCADE,
    -- The link the email carries; null for a notice. A link replaced by a newer one is deleted,
    -- and its email with it: an obsolete link is never sent.
    token_hash bytea REFERENCES auth.one_time_tokens (token_hash) ON DELETE CASCADE,
    kind text NOT NULL,
    status text NOT NULL DEFAULT 'pending'
        CHECK (status IN ('pending', 'sending', 'sent', 'failed', 'uncertain', 'expired')),
    -- The key that sealed content: an instance only claims what it can open.
    key_id text NOT NULL,
    content bytea,
    attempts integer NOT NULL DEFAULT 0,
    -- Attempts whose outcome is unknown: the server's last reply was lost, or the service died.
    uncertain_attempts integer NOT NULL DEFAULT 0,
    -- When a pending email is due; for one being sent, when its attempt is given up as lost.
    next_attempt_at timestamptz NOT NULL,
    -- Why the last attempt failed. Never holds an address, a link or a code.
    reason text,
    created_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL,
    finished_at timestamptz,
    CHECK ((finished_at IS NULL) = (status IN ('pending', 'sending'))),
    CHECK ((content IS NULL) = (finished_at IS NOT NULL))
);

CREATE INDEX email_deliveries_next_attempt_at_idx ON auth.email_deliveries (next_attempt_at) WHERE finished_at IS NULL;
CREATE INDEX email_deliveries_expires_at_idx ON auth.email_deliveries (expires_at);
CREATE INDEX email_deliveries_finished_at_idx ON auth.email_deliveries (finished_at) WHERE finished_at IS NOT NULL;
-- The foreign keys look rows up by these when a link or a user is deleted.
CREATE INDEX email_deliveries_token_hash_idx ON auth.email_deliveries (token_hash);
CREATE INDEX email_deliveries_user_id_idx ON auth.email_deliveries (user_id);
