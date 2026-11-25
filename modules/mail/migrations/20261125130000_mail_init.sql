CREATE SCHEMA mail;
GRANT USAGE ON SCHEMA mail TO app;

CREATE TABLE mail.suppressions (
    email_hash bytea PRIMARY KEY,
    reason text NOT NULL CHECK (reason IN ('bounce', 'complaint', 'provider')),
    created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE mail.webhook_events (
    id text PRIMARY KEY,
    received_at timestamptz NOT NULL DEFAULT now()
);

GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA mail TO app;
