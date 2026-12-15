-- Fresh proofs before a password or email change: reauthentication codes, which a signed-in user
-- asks for by email and which only work in the session that asked for them.
ALTER TABLE auth.one_time_tokens DROP CONSTRAINT one_time_tokens_purpose_check;
ALTER TABLE auth.one_time_tokens ADD CONSTRAINT one_time_tokens_purpose_check
    CHECK (purpose IN ('email_confirmation', 'password_recovery', 'magic_link', 'email_change', 'invite', 'reauthentication'));

-- The latest fresh proof a session made: a second factor verified in it, or the password
-- recovery link that opened it. A password or email change uses it up.
ALTER TABLE auth.sessions ADD COLUMN reauthenticated_at timestamptz;

-- Which address already confirmed a secure email change to new_email; the change applies once
-- the other one does too.
ALTER TABLE auth.users ADD COLUMN email_change_confirmed_by text
    CHECK (email_change_confirmed_by IN ('current_address', 'new_address'));
