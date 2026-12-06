-- UAD-E07-WP02-T01 (#496): organization and tenant model, PostgreSQL 16. Proposed contract 1.0.0.
-- Tenant = data boundary: every user_data row carries tenant_id, every primary key starts with it,
-- and every foreign key inside user_data includes it.
-- Organization = relationship: an organization exists only as a row inside a tenant; it owns no data.
-- device and observation carry only the columns needed for the row-policy tests; their full
-- definitions belong to the user data model (#237) and the observation envelope (#251).
-- The table section between the pg-only blocks is also valid SQLite; the tests read keys from it.

-- pg-only:begin
CREATE SCHEMA IF NOT EXISTS user_data;
SET search_path TO user_data;
-- pg-only:end

CREATE TABLE tenant (
    tenant_id uuid NOT NULL,
    display_name text NOT NULL,
    PRIMARY KEY (tenant_id)
);

CREATE TABLE tenant_organization (
    tenant_id uuid NOT NULL,
    organization_id uuid NOT NULL,
    kind text NOT NULL CHECK (kind IN ('owner', 'member_organization', 'managed_service_provider')),
    display_name text NOT NULL,
    PRIMARY KEY (tenant_id, organization_id),
    FOREIGN KEY (tenant_id) REFERENCES tenant (tenant_id)
);

CREATE TABLE tenant_membership (
    tenant_id uuid NOT NULL,
    member_id uuid NOT NULL,
    organization_id uuid,
    role text NOT NULL CHECK (role IN ('owner', 'admin', 'member')),
    effective_from timestamptz NOT NULL,
    effective_to timestamptz,
    PRIMARY KEY (tenant_id, member_id),
    FOREIGN KEY (tenant_id) REFERENCES tenant (tenant_id),
    FOREIGN KEY (tenant_id, organization_id) REFERENCES tenant_organization (tenant_id, organization_id),
    CHECK (effective_to IS NULL OR effective_to > effective_from)
);

CREATE TABLE device (
    tenant_id uuid NOT NULL,
    device_id uuid NOT NULL,
    logical_device_id text NOT NULL,
    PRIMARY KEY (tenant_id, device_id),
    UNIQUE (tenant_id, logical_device_id),
    FOREIGN KEY (tenant_id) REFERENCES tenant (tenant_id)
);

CREATE TABLE observation (
    tenant_id uuid NOT NULL,
    observation_id uuid NOT NULL,
    device_id uuid NOT NULL,
    PRIMARY KEY (tenant_id, observation_id),
    FOREIGN KEY (tenant_id, device_id) REFERENCES device (tenant_id, device_id)
);

-- pg-only:begin
-- Row policy. The tenant context is set per transaction only:
--   BEGIN; SELECT set_config('uad.tenant_id', '<tenant uuid>', true); ...; COMMIT;
-- set_config(..., true) is SET LOCAL: it ends with the transaction, so a pooled connection
-- does not carry it to the next request. Pools also run DISCARD ALL when a connection is returned.
-- Without a context the setting is NULL or '' (after a reset); NULLIF turns '' into NULL,
-- so no row matches and writes fail the WITH CHECK: fail closed.
ALTER TABLE tenant ENABLE ROW LEVEL SECURITY;
ALTER TABLE tenant FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON tenant
    USING (tenant_id = NULLIF(current_setting('uad.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('uad.tenant_id', true), '')::uuid);

ALTER TABLE tenant_organization ENABLE ROW LEVEL SECURITY;
ALTER TABLE tenant_organization FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON tenant_organization
    USING (tenant_id = NULLIF(current_setting('uad.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('uad.tenant_id', true), '')::uuid);

ALTER TABLE tenant_membership ENABLE ROW LEVEL SECURITY;
ALTER TABLE tenant_membership FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON tenant_membership
    USING (tenant_id = NULLIF(current_setting('uad.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('uad.tenant_id', true), '')::uuid);

ALTER TABLE device ENABLE ROW LEVEL SECURITY;
ALTER TABLE device FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON device
    USING (tenant_id = NULLIF(current_setting('uad.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('uad.tenant_id', true), '')::uuid);

ALTER TABLE observation ENABLE ROW LEVEL SECURITY;
ALTER TABLE observation FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON observation
    USING (tenant_id = NULLIF(current_setting('uad.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('uad.tenant_id', true), '')::uuid);
-- pg-only:end
