CREATE SCHEMA identity;
GRANT USAGE ON SCHEMA identity TO app;

CREATE TABLE identity.users (
    id uuid PRIMARY KEY DEFAULT uuidv7(),
    email_index bytea NOT NULL UNIQUE,
    email_sealed bytea NOT NULL,
    name_sealed bytea,
    email_verified_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE identity.passwords (
    user_id uuid PRIMARY KEY REFERENCES identity.users ON DELETE CASCADE,
    hash text NOT NULL,
    updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE identity.sessions (
    id uuid PRIMARY KEY DEFAULT uuidv7(),
    user_id uuid NOT NULL REFERENCES identity.users ON DELETE CASCADE,
    token_hash bytea NOT NULL UNIQUE,
    aal smallint NOT NULL CHECK (aal IN (1, 2, 3)),
    authenticated_at timestamptz NOT NULL DEFAULT now(),
    created_at timestamptz NOT NULL DEFAULT now(),
    last_seen_at timestamptz NOT NULL DEFAULT now(),
    expires_at timestamptz NOT NULL,
    user_agent text NOT NULL DEFAULT '',
    ip_prefix text NOT NULL DEFAULT ''
);
CREATE INDEX sessions_user ON identity.sessions (user_id);
CREATE INDEX sessions_expiry ON identity.sessions (expires_at);

CREATE TABLE identity.tokens (
    token_hash bytea PRIMARY KEY,
    user_id uuid NOT NULL REFERENCES identity.users ON DELETE CASCADE,
    purpose text NOT NULL CHECK (purpose IN ('verify_email', 'reset_password', 'magic_link')),
    binding bytea,
    expires_at timestamptz NOT NULL
);
CREATE INDEX tokens_user ON identity.tokens (user_id, purpose);

CREATE TABLE identity.totp (
    user_id uuid PRIMARY KEY REFERENCES identity.users ON DELETE CASCADE,
    secret bytea NOT NULL,
    confirmed_at timestamptz,
    last_step bigint NOT NULL DEFAULT 0
);

CREATE TABLE identity.recovery_codes (
    user_id uuid NOT NULL REFERENCES identity.users ON DELETE CASCADE,
    code_hash bytea NOT NULL,
    PRIMARY KEY (user_id, code_hash)
);

CREATE TABLE identity.passkeys (
    id uuid PRIMARY KEY DEFAULT uuidv7(),
    user_id uuid NOT NULL REFERENCES identity.users ON DELETE CASCADE,
    credential_id bytea NOT NULL UNIQUE,
    passkey jsonb NOT NULL,
    name text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    last_used_at timestamptz
);
CREATE INDEX passkeys_user ON identity.passkeys (user_id);

CREATE TABLE identity.ceremonies (
    id uuid PRIMARY KEY DEFAULT uuidv7(),
    user_id uuid REFERENCES identity.users ON DELETE CASCADE,
    kind text NOT NULL CHECK (kind IN ('register', 'login', 'oidc')),
    state jsonb NOT NULL,
    expires_at timestamptz NOT NULL
);

CREATE TABLE identity.oauth_accounts (
    provider text NOT NULL,
    subject text NOT NULL,
    user_id uuid NOT NULL REFERENCES identity.users ON DELETE CASCADE,
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (provider, subject)
);
CREATE INDEX oauth_accounts_user ON identity.oauth_accounts (user_id);

GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA identity TO app;
