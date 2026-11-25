DO $$
BEGIN
    IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'app') THEN
        CREATE ROLE app NOLOGIN;
    END IF;
EXCEPTION
    WHEN duplicate_object OR unique_violation THEN NULL;
END
$$;

CREATE SCHEMA kernel;
GRANT USAGE ON SCHEMA kernel TO app;

CREATE TABLE kernel.jobs (
    id uuid PRIMARY KEY DEFAULT uuidv7(),
    name text NOT NULL,
    payload jsonb NOT NULL DEFAULT 'null',
    scheduled boolean NOT NULL DEFAULT false,
    state text NOT NULL DEFAULT 'pending' CHECK (state IN ('pending', 'running', 'done', 'dead')),
    run_at timestamptz NOT NULL DEFAULT now(),
    attempts integer NOT NULL DEFAULT 0,
    max_attempts integer NOT NULL DEFAULT 10,
    locked_until timestamptz,
    last_error text,
    created_at timestamptz NOT NULL DEFAULT now(),
    finished_at timestamptz
);

CREATE INDEX jobs_pending ON kernel.jobs (run_at) WHERE state = 'pending';
CREATE INDEX jobs_running ON kernel.jobs (locked_until) WHERE state = 'running';
CREATE INDEX jobs_finished ON kernel.jobs (finished_at) WHERE state IN ('done', 'dead');
CREATE UNIQUE INDEX jobs_schedule ON kernel.jobs (name) WHERE scheduled;

CREATE FUNCTION kernel.notify_jobs() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    PERFORM pg_notify('kernel_jobs', '');
    RETURN NULL;
END
$$;

CREATE TRIGGER jobs_notify AFTER INSERT ON kernel.jobs
    FOR EACH STATEMENT EXECUTE FUNCTION kernel.notify_jobs();

GRANT SELECT, INSERT, UPDATE, DELETE ON kernel.jobs TO app;
