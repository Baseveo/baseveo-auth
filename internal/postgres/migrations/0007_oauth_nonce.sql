-- The OpenID Connect nonce of each OAuth sign-in, which the provider's ID token must carry.
-- Flows started before this migration have none; plain OAuth providers do not use it.
ALTER TABLE auth.oauth_flows ADD COLUMN nonce text NOT NULL DEFAULT '';
