-- One row per wrong second factor or recovery code, so that a user gets at most a few of them
-- over a short window, whatever the number of challenges. Rows older than the window are deleted
-- when the user's wrong codes are counted, and all of them when a right code is accepted.
CREATE TABLE auth.factor_failures (
    user_id uuid NOT NULL REFERENCES auth.users (id) ON DELETE CASCADE,
    failed_at timestamptz NOT NULL
);

CREATE INDEX factor_failures_user_id_failed_at_idx ON auth.factor_failures (user_id, failed_at);
