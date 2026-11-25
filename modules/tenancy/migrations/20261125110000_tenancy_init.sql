CREATE SCHEMA tenancy;
GRANT USAGE ON SCHEMA tenancy TO app;

CREATE TABLE tenancy.organizations (
    id uuid PRIMARY KEY,
    name text NOT NULL,
    personal_owner uuid UNIQUE REFERENCES identity.users ON DELETE CASCADE,
    require_mfa boolean NOT NULL DEFAULT false,
    require_device_bound_admins boolean NOT NULL DEFAULT false,
    created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE tenancy.roles (
    id uuid PRIMARY KEY DEFAULT uuidv7(),
    org_id uuid NOT NULL REFERENCES tenancy.organizations ON DELETE CASCADE,
    name text NOT NULL,
    builtin text CHECK (builtin IN ('owner', 'admin', 'member', 'billing')),
    permissions text[] NOT NULL DEFAULT '{}',
    UNIQUE (org_id, name)
);

CREATE TABLE tenancy.memberships (
    org_id uuid NOT NULL REFERENCES tenancy.organizations ON DELETE CASCADE,
    user_id uuid NOT NULL REFERENCES identity.users ON DELETE CASCADE,
    role_id uuid NOT NULL REFERENCES tenancy.roles,
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (org_id, user_id)
);
CREATE INDEX memberships_user ON tenancy.memberships (user_id);
CREATE INDEX memberships_role ON tenancy.memberships (role_id);

CREATE TABLE tenancy.invitations (
    id uuid PRIMARY KEY DEFAULT uuidv7(),
    org_id uuid NOT NULL REFERENCES tenancy.organizations ON DELETE CASCADE,
    email_index bytea NOT NULL,
    email_sealed bytea NOT NULL,
    role_id uuid NOT NULL REFERENCES tenancy.roles ON DELETE CASCADE,
    token_hash bytea NOT NULL UNIQUE,
    invited_by uuid REFERENCES identity.users ON DELETE SET NULL,
    expires_at timestamptz NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (org_id, email_index)
);

CREATE TABLE tenancy.api_keys (
    id uuid PRIMARY KEY DEFAULT uuidv7(),
    org_id uuid NOT NULL REFERENCES tenancy.organizations ON DELETE CASCADE,
    name text NOT NULL,
    token_hash bytea NOT NULL UNIQUE,
    permissions text[] NOT NULL,
    created_by uuid REFERENCES identity.users ON DELETE SET NULL,
    expires_at timestamptz,
    last_used_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX api_keys_org ON tenancy.api_keys (org_id);
CREATE INDEX api_keys_creator ON tenancy.api_keys (created_by);
CREATE INDEX invitations_role ON tenancy.invitations (role_id);
CREATE INDEX invitations_inviter ON tenancy.invitations (invited_by);

ALTER TABLE tenancy.organizations ENABLE ROW LEVEL SECURITY;
ALTER TABLE tenancy.roles ENABLE ROW LEVEL SECURITY;
ALTER TABLE tenancy.memberships ENABLE ROW LEVEL SECURITY;
ALTER TABLE tenancy.invitations ENABLE ROW LEVEL SECURITY;
ALTER TABLE tenancy.api_keys ENABLE ROW LEVEL SECURITY;

CREATE POLICY tenant ON tenancy.memberships
    USING (org_id = kernel.current_org() OR user_id = kernel.current_user_id())
    WITH CHECK (org_id = kernel.current_org());
CREATE POLICY tenant ON tenancy.organizations
    USING (id = kernel.current_org() OR EXISTS (
        SELECT 1 FROM tenancy.memberships m WHERE m.org_id = organizations.id AND m.user_id = kernel.current_user_id()
    ))
    WITH CHECK (id = kernel.current_org());
CREATE POLICY tenant ON tenancy.roles
    USING (org_id = kernel.current_org() OR EXISTS (
        SELECT 1 FROM tenancy.memberships m WHERE m.role_id = roles.id AND m.user_id = kernel.current_user_id()
    ))
    WITH CHECK (org_id = kernel.current_org());
CREATE POLICY tenant ON tenancy.invitations USING (org_id = kernel.current_org());
CREATE POLICY tenant ON tenancy.api_keys USING (org_id = kernel.current_org());

GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA tenancy TO app;
