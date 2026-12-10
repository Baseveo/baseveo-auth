-- Let the hourly cleanup find expired refresh tokens, revoked sessions and never-confirmed
-- accounts without scanning every row.
CREATE INDEX refresh_tokens_expires_at_idx ON auth.refresh_tokens (expires_at);
CREATE INDEX sessions_revoked_at_idx ON auth.sessions (revoked_at) WHERE revoked_at IS NOT NULL;
CREATE INDEX users_unconfirmed_created_at_idx ON auth.users (created_at, id)
    WHERE email_confirmed_at IS NULL AND last_sign_in_at IS NULL AND NOT is_anonymous AND deleted_at IS NULL;
