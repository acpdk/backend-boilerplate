CREATE UNLOGGED TABLE kernel.rate_limits (
    key bytea PRIMARY KEY,
    window_start timestamptz NOT NULL,
    hits integer NOT NULL
);
CREATE INDEX rate_limits_window ON kernel.rate_limits (window_start);
GRANT SELECT, INSERT, UPDATE, DELETE ON kernel.rate_limits TO app;
