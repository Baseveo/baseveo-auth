-- One row per failed email code, so that an account accepts at most 20 of them over any 24 hours,
-- all purposes together. Rows older than the window are deleted when the account's
-- failures are counted.
CREATE TABLE auth.code_failures (
    user_id uuid NOT NULL REFERENCES auth.users (id) ON DELETE CASCADE,
    failed_at timestamptz NOT NULL
);

CREATE INDEX code_failures_user_id_failed_at_idx ON auth.code_failures (user_id, failed_at);
