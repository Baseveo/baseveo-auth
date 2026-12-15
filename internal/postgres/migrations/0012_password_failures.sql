-- One row per failed password sign-in, by normalized address rather than by user, so that an
-- address without an account is counted the same way and the limit reveals no account. Rows older
-- than the window are deleted when the address's failures are counted, all of the address's rows
-- when its right password is given, and the others by the hourly cleanup.
CREATE TABLE auth.password_failures (
    email text NOT NULL,
    failed_at timestamptz NOT NULL
);

CREATE INDEX password_failures_email_failed_at_idx ON auth.password_failures (email, failed_at);
CREATE INDEX password_failures_failed_at_idx ON auth.password_failures (failed_at);
