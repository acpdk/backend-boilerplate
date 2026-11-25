CREATE SCHEMA privacy;
GRANT USAGE ON SCHEMA privacy TO app;

CREATE TABLE privacy.consents (
    id uuid PRIMARY KEY DEFAULT uuidv7(),
    user_id uuid NOT NULL,
    purpose text NOT NULL,
    granted boolean NOT NULL,
    policy_version text NOT NULL,
    source text NOT NULL CHECK (source IN ('user', 'gpc')),
    created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX consents_user ON privacy.consents (user_id, purpose, created_at DESC);

CREATE TABLE privacy.requests (
    id uuid PRIMARY KEY DEFAULT uuidv7(),
    user_id uuid,
    org_id uuid,
    requested_by uuid NOT NULL,
    kind text NOT NULL CHECK (kind IN ('export', 'erasure')),
    status text NOT NULL CHECK (status IN ('pending', 'ready', 'expired', 'scheduled', 'completed', 'failed', 'cancelled')),
    due_at timestamptz,
    result bytea,
    expires_at timestamptz,
    detail text,
    created_at timestamptz NOT NULL DEFAULT now(),
    completed_at timestamptz,
    CHECK ((user_id IS NULL) <> (org_id IS NULL))
);
CREATE INDEX requests_user ON privacy.requests (user_id, created_at DESC) WHERE user_id IS NOT NULL;
CREATE INDEX requests_org ON privacy.requests (org_id, created_at DESC) WHERE org_id IS NOT NULL;
CREATE INDEX requests_expiry ON privacy.requests (expires_at) WHERE result IS NOT NULL;

ALTER TABLE privacy.consents ENABLE ROW LEVEL SECURITY;
ALTER TABLE privacy.requests ENABLE ROW LEVEL SECURITY;
CREATE POLICY owner ON privacy.consents USING (user_id = kernel.current_user_id());
CREATE POLICY owner ON privacy.requests USING (user_id = kernel.current_user_id() OR org_id = kernel.current_org());

CREATE FUNCTION privacy.expire_exports() RETURNS bigint
    LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, privacy AS $$
    WITH expired AS (
        UPDATE privacy.requests SET result = NULL, status = 'expired'
        WHERE result IS NOT NULL AND expires_at < now() RETURNING 1
    )
    SELECT count(*) FROM expired
$$;
REVOKE ALL ON FUNCTION privacy.expire_exports() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION privacy.expire_exports() TO app;

CREATE FUNCTION privacy.stalled_erasures(job text) RETURNS TABLE (id uuid, user_id uuid)
    LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, privacy, kernel AS $$
    SELECT r.id, r.user_id FROM privacy.requests r
    WHERE r.kind = 'erasure' AND r.status IN ('scheduled', 'pending') AND r.due_at < now() - interval '1 hour'
      AND NOT EXISTS (
          SELECT 1 FROM kernel.jobs j
          WHERE j.name = job AND j.state IN ('pending', 'running') AND j.payload->>'request_id' = r.id::text
      )
$$;
REVOKE ALL ON FUNCTION privacy.stalled_erasures(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION privacy.stalled_erasures(text) TO app;

GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA privacy TO app;
