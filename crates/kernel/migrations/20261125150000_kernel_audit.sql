CREATE TABLE kernel.audit_log (
    id uuid PRIMARY KEY DEFAULT uuidv7(),
    at timestamptz NOT NULL DEFAULT now(),
    action text NOT NULL,
    actor_id uuid,
    org_id uuid,
    target text,
    ip_prefix text
);
CREATE INDEX audit_log_org ON kernel.audit_log (org_id, at DESC) WHERE org_id IS NOT NULL;
CREATE INDEX audit_log_actor ON kernel.audit_log (actor_id, at DESC) WHERE actor_id IS NOT NULL;
CREATE INDEX audit_log_at ON kernel.audit_log (at);

ALTER TABLE kernel.audit_log ENABLE ROW LEVEL SECURITY;
CREATE POLICY read ON kernel.audit_log FOR SELECT
    USING (org_id = kernel.current_org() OR actor_id = kernel.current_user_id());
CREATE POLICY write ON kernel.audit_log FOR INSERT WITH CHECK (true);
GRANT SELECT, INSERT ON kernel.audit_log TO app;

CREATE FUNCTION kernel.prune_audit_log(retention interval) RETURNS bigint
    LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, kernel AS $$
    WITH deleted AS (DELETE FROM kernel.audit_log WHERE at < now() - greatest(retention, interval '30 days') RETURNING 1)
    SELECT count(*) FROM deleted
$$;
REVOKE ALL ON FUNCTION kernel.prune_audit_log(interval) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION kernel.prune_audit_log(interval) TO app;
