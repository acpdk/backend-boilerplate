CREATE SCHEMA push;
GRANT USAGE ON SCHEMA push TO app;

CREATE TABLE push.devices (
    id uuid PRIMARY KEY DEFAULT uuidv7(),
    user_id uuid NOT NULL REFERENCES identity.users ON DELETE CASCADE,
    session_id uuid NOT NULL UNIQUE REFERENCES identity.sessions ON DELETE CASCADE,
    platform text NOT NULL CHECK (platform IN ('apns', 'fcm')),
    sandbox boolean NOT NULL DEFAULT false,
    token_index bytea NOT NULL UNIQUE,
    token bytea NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX devices_user ON push.devices (user_id);

ALTER TABLE push.devices ENABLE ROW LEVEL SECURITY;
CREATE POLICY owner ON push.devices USING (user_id = kernel.current_user_id());
GRANT SELECT, INSERT, DELETE ON push.devices TO app;

CREATE FUNCTION push.release_token(index bytea) RETURNS void
    LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, push AS $$
    DELETE FROM push.devices WHERE token_index = index
$$;
REVOKE ALL ON FUNCTION push.release_token(bytea) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION push.release_token(bytea) TO app;
