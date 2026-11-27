CREATE TABLE identity.device_challenges (
    challenge_hash bytea PRIMARY KEY,
    expires_at timestamptz NOT NULL
);

GRANT SELECT, INSERT, DELETE ON identity.device_challenges TO app;
