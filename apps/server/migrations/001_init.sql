-- Times are epoch milliseconds as double precision: exact for integers up to 2^53
-- and for the fractional ms the store contract allows (a bigint / integer column would reject them).
-- Only created_at is a timestamptz. Applied once by migrate(), which also owns schema_migrations.

CREATE TABLE users (
  id                   uuid PRIMARY KEY,
  email                text NOT NULL UNIQUE, -- stored normalized (trim + lowercase)
  name                 text NOT NULL,
  password_hash        text NOT NULL,
  is_admin             boolean NOT NULL DEFAULT false,
  disabled             boolean NOT NULL DEFAULT false,
  must_change_password boolean NOT NULL DEFAULT false,
  temporary_until      double precision, -- until when a temporary password is good; null: no limit
  created_at           timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE apps (
  client_id                 text PRIMARY KEY,
  name                      text NOT NULL,
  type                      text NOT NULL CHECK (type IN ('web', 'public', 'service')),
  secret_hash               text,
  redirect_uris             text[] NOT NULL DEFAULT '{}',
  post_logout_redirect_uris text[] NOT NULL DEFAULT '{}',
  cors_origins              text[] NOT NULL DEFAULT '{}',
  audience                  text,
  extra_scopes              text[] NOT NULL DEFAULT '{}',
  refresh_enabled           boolean NOT NULL DEFAULT true,
  disabled                  boolean NOT NULL DEFAULT false,
  created_at                timestamptz NOT NULL DEFAULT now(),
  CONSTRAINT apps_secret_matches_type CHECK ((type = 'public') = (secret_hash IS NULL)),
  CONSTRAINT apps_service_has_audience CHECK (type <> 'service' OR audience IS NOT NULL)
);

CREATE TABLE sso_sessions (
  sid                   uuid PRIMARY KEY,
  -- A login form sent twice over a session of the same user makes two, and the browser keeps the
  -- cookie of one of them. They have the same browser_id, and end together.
  browser_id            uuid NOT NULL,
  cookie_hash           text NOT NULL UNIQUE,
  previous_cookie_hash  text, -- the cookie that this one replaced: it leads to what has to end
  -- Until then it also opens the session. Only after a reset of one's own password, and until the
  -- new cookie is used or the user signs in again.
  previous_cookie_until double precision,
  user_id               uuid NOT NULL REFERENCES users ON DELETE CASCADE,
  auth_time_ms          double precision NOT NULL,
  amr                   text[] NOT NULL,
  restricted            boolean NOT NULL DEFAULT false,
  credential_hash       text, -- SHA-256 hex of the password_hash that opened a restricted session
  expires_at            double precision NOT NULL,
  CONSTRAINT sso_sessions_restricted_has_credential
    CHECK (restricted = (credential_hash IS NOT NULL))
);
CREATE INDEX sso_sessions_user_idx ON sso_sessions (user_id);
CREATE INDEX sso_sessions_expires_idx ON sso_sessions (expires_at);
CREATE INDEX sso_sessions_browser_idx ON sso_sessions (browser_id);
CREATE INDEX sso_sessions_previous_idx ON sso_sessions (previous_cookie_hash);

CREATE TABLE authorization_requests (
  id            text PRIMARY KEY,
  request       jsonb NOT NULL,
  created_at_ms double precision NOT NULL,
  expires_at    double precision NOT NULL,
  confirmed_sid uuid -- the session opened for it, or in which its user said yes; no FK: it may end
);
CREATE INDEX authorization_requests_expires_idx ON authorization_requests (expires_at);

CREATE TABLE authorization_codes (
  code_hash         text PRIMARY KEY,
  client_id         text NOT NULL REFERENCES apps ON DELETE CASCADE,
  redirect_uri      text NOT NULL,
  code_challenge    text NOT NULL,
  nonce             text,
  scope             text[] NOT NULL,
  audience          text,
  user_id           uuid NOT NULL REFERENCES users ON DELETE CASCADE,
  sid               uuid NOT NULL, -- no FK: a used code outlives its SSO session
  auth_time_ms      double precision NOT NULL,
  amr               text[] NOT NULL,
  expires_at        double precision NOT NULL,
  used_at           double precision,
  replayed_at       double precision,
  family_id         text,
  access_jti        text,
  access_expires_at double precision
);
CREATE INDEX authorization_codes_client_idx ON authorization_codes (client_id);
CREATE INDEX authorization_codes_user_idx ON authorization_codes (user_id);
CREATE INDEX authorization_codes_sid_idx ON authorization_codes (sid);
CREATE INDEX authorization_codes_expires_idx ON authorization_codes (expires_at);
CREATE INDEX authorization_codes_family_idx ON authorization_codes (family_id);

CREATE TABLE refresh_tokens (
  token_hash        text PRIMARY KEY, -- SHA-256 hex of the token; the token itself is never stored
  family_id         text NOT NULL,
  subject           text NOT NULL,
  expires_at        double precision NOT NULL,
  family_expires_at double precision,
  session           json,             -- (json, not jsonb: keeps \u0000 in claims) cleared on consume (the row becomes a slim marker)
  consumed_at       double precision,
  client_id         text,             -- copied from the session's claims (client binding)
  sid               uuid              -- copied from the session's claims (logout)
);
CREATE INDEX refresh_tokens_subject_idx ON refresh_tokens (subject);
-- The pruning of revoked_families and authorization_codes looks rows up by family. The one of this
-- table asks for the last expiry of a family, which may have thousands of rows: with family_id alone,
-- it would read all of them for each one.
CREATE INDEX refresh_tokens_family_idx ON refresh_tokens (family_id, expires_at);
CREATE INDEX refresh_tokens_expires_idx ON refresh_tokens (expires_at);
CREATE INDEX refresh_tokens_client_idx ON refresh_tokens (client_id);
CREATE INDEX refresh_tokens_sid_idx ON refresh_tokens (sid);

CREATE TABLE revoked_families (
  family_id  text PRIMARY KEY,
  revoked_at double precision NOT NULL
);
CREATE INDEX revoked_families_revoked_idx ON revoked_families (revoked_at);

CREATE TABLE revoked_jtis (
  jti        text PRIMARY KEY,
  expires_at double precision NOT NULL
);
CREATE INDEX revoked_jtis_expires_idx ON revoked_jtis (expires_at);

-- src/db/prune.ts deletes old rows every hour, with two rules about refresh tokens:
-- * Consumed refresh_tokens stay as long as any token of their family, so that one that comes back
--   late still ends the family; and all of them for 5 minutes more, so that revokeSubject still finds
--   an in-flight family.
-- * From the library example: do NOT delete revoked_families rows while any of their tokens may still
--   be saved or consumed: only once no refresh_tokens row of that family remains and the family's
--   longest possible lifetime (sessionMaxAge / refresh TTL) has passed.

CREATE TABLE signing_keys (
  kid            text PRIMARY KEY,
  line           text NOT NULL CHECK (line IN ('access', 'id')),
  alg            text NOT NULL,
  status         text NOT NULL CHECK (status IN ('active', 'next', 'retiring')),
  sealed_private text,
  public_jwk     jsonb NOT NULL,
  created_at_ms  double precision NOT NULL,
  retired_at_ms  double precision
);
CREATE UNIQUE INDEX signing_keys_current_idx ON signing_keys (line, status)
  WHERE status IN ('active', 'next');

CREATE TABLE sealed_secrets (
  name   text PRIMARY KEY,
  sealed text NOT NULL
);
