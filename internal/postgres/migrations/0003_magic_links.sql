-- Users who sign in only with email links have no password.
ALTER TABLE auth.users ALTER COLUMN password_hash DROP NOT NULL;

ALTER TABLE auth.one_time_tokens DROP CONSTRAINT one_time_tokens_purpose_check;
ALTER TABLE auth.one_time_tokens ADD CONSTRAINT one_time_tokens_purpose_check
    CHECK (purpose IN ('email_confirmation', 'password_recovery', 'magic_link'));

-- Each email also carries a six-digit code, stored as its SHA-256 next to the link token.
-- Wrong codes are counted so that a code stops working after a few guesses.
ALTER TABLE auth.one_time_tokens
    ADD COLUMN code_hash bytea,
    ADD COLUMN failed_code_attempts integer NOT NULL DEFAULT 0;
