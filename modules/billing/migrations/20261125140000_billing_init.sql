CREATE SCHEMA billing;
GRANT USAGE ON SCHEMA billing TO app;

CREATE TABLE billing.customers (
    org_id uuid PRIMARY KEY,
    paddle_customer_id text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE billing.subscriptions (
    id text PRIMARY KEY,
    org_id uuid NOT NULL,
    status text NOT NULL,
    price_ids text[] NOT NULL,
    current_period_end timestamptz,
    scheduled_change text,
    scheduled_change_at timestamptz,
    source_updated_at timestamptz NOT NULL,
    synced_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX subscriptions_org ON billing.subscriptions (org_id);

CREATE TABLE billing.webhook_events (
    id text PRIMARY KEY,
    event_type text NOT NULL,
    payload jsonb NOT NULL,
    received_at timestamptz NOT NULL DEFAULT now(),
    processed_at timestamptz
);

ALTER TABLE billing.customers ENABLE ROW LEVEL SECURITY;
ALTER TABLE billing.subscriptions ENABLE ROW LEVEL SECURITY;
CREATE POLICY tenant ON billing.customers USING (org_id = kernel.current_org());
CREATE POLICY tenant ON billing.subscriptions USING (org_id = kernel.current_org());

GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA billing TO app;
