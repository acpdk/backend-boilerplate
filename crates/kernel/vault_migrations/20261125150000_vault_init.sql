DO $$
BEGIN
    IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'app') THEN
        CREATE ROLE app NOLOGIN;
    END IF;
EXCEPTION
    WHEN duplicate_object OR unique_violation THEN NULL;
END
$$;

CREATE SCHEMA vault;
GRANT USAGE ON SCHEMA vault TO app;

CREATE TABLE vault.data_keys (
    subject_id uuid PRIMARY KEY,
    wrapped_key bytea NOT NULL,
    kek_version smallint NOT NULL DEFAULT 1,
    created_at timestamptz NOT NULL DEFAULT now()
);

GRANT SELECT, INSERT, DELETE ON vault.data_keys TO app;
