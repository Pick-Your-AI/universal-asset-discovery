-- Retention schema snippet for UAD-E14-WP14-T01 (#1081). Target: PostgreSQL 16.
-- Not yet numbered: it joins the migration sequence when the base user_data
-- migration lands. Apply as a superuser in one transaction
-- (psql --single-transaction -v ON_ERROR_STOP=1). Rollback: retention_schema_rollback.sql.
--
-- Every table is tenant-scoped with forced row-level security on the session
-- setting uad.tenant_id. No table has a payload column: tombstones and audit
-- counts carry identifiers, a SHA-256 digest, reasons, times and counts only.

CREATE SCHEMA IF NOT EXISTS user_data;
REVOKE ALL ON SCHEMA user_data FROM PUBLIC;

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'uad_retention_worker') THEN
        CREATE ROLE uad_retention_worker NOLOGIN;
    END IF;
END $$;

-- One explicit TTL per tenant and class. No defaults: a tenant without all
-- four rows has no complete policy and the engine refuses to expire its data.
CREATE TABLE user_data.retention_policies (
    tenant_id uuid NOT NULL,
    record_class text NOT NULL
        CHECK (record_class IN ('raw_data', 'projected_history', 'audit_logs', 'platform_backups')),
    ttl interval NOT NULL CHECK (ttl >= interval '0'),
    consent_grace interval NOT NULL DEFAULT interval '0' CHECK (consent_grace >= interval '0'),
    updated_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, record_class)
);

-- device_id NULL means tenant-wide consent.
CREATE TABLE user_data.consents (
    consent_id uuid PRIMARY KEY,
    tenant_id uuid NOT NULL,
    device_id uuid NULL,
    purpose text NOT NULL CHECK (length(purpose) >= 1),
    granted_at timestamptz NOT NULL,
    revoked_at timestamptz NULL CHECK (revoked_at IS NULL OR revoked_at >= granted_at)
);

CREATE TABLE user_data.legal_holds (
    hold_id uuid PRIMARY KEY,
    tenant_id uuid NOT NULL,
    scope text NOT NULL CHECK (scope IN ('tenant', 'device', 'record')),
    target_id uuid NULL,
    reason text NOT NULL CHECK (length(reason) >= 1),
    placed_at timestamptz NOT NULL,
    released_at timestamptz NULL CHECK (released_at IS NULL OR released_at >= placed_at),
    CONSTRAINT legal_holds_target_matches_scope CHECK ((scope = 'tenant') = (target_id IS NULL))
);

CREATE TABLE user_data.retention_tombstones (
    tombstone_id uuid PRIMARY KEY,
    tenant_id uuid NOT NULL,
    record_class text NOT NULL
        CHECK (record_class IN ('raw_data', 'projected_history', 'platform_backups')),
    record_id uuid NOT NULL,
    device_id uuid NULL,
    source_id uuid NULL,
    source_record_id text NULL,
    payload_sha256 char(64) NOT NULL CHECK (payload_sha256 ~ '^[0-9a-f]{64}$'),
    reason text NOT NULL CHECK (reason IN ('expired_ttl', 'expired_consent')),
    effective_at timestamptz NOT NULL,
    UNIQUE (tenant_id, record_id)
);

CREATE TABLE user_data.retention_audit_counts (
    run_id uuid NOT NULL,
    run_at timestamptz NOT NULL,
    tenant_id uuid NOT NULL,
    record_class text NOT NULL
        CHECK (record_class IN ('raw_data', 'projected_history', 'audit_logs', 'platform_backups')),
    action text NOT NULL CHECK (action IN ('retained', 'held', 'expired_ttl', 'expired_consent')),
    record_count integer NOT NULL CHECK (record_count >= 0),
    PRIMARY KEY (run_id, tenant_id, record_class, action)
);

ALTER TABLE user_data.retention_policies ENABLE ROW LEVEL SECURITY;
ALTER TABLE user_data.retention_policies FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON user_data.retention_policies
    USING (tenant_id = NULLIF(current_setting('uad.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('uad.tenant_id', true), '')::uuid);

ALTER TABLE user_data.consents ENABLE ROW LEVEL SECURITY;
ALTER TABLE user_data.consents FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON user_data.consents
    USING (tenant_id = NULLIF(current_setting('uad.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('uad.tenant_id', true), '')::uuid);

ALTER TABLE user_data.legal_holds ENABLE ROW LEVEL SECURITY;
ALTER TABLE user_data.legal_holds FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON user_data.legal_holds
    USING (tenant_id = NULLIF(current_setting('uad.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('uad.tenant_id', true), '')::uuid);

ALTER TABLE user_data.retention_tombstones ENABLE ROW LEVEL SECURITY;
ALTER TABLE user_data.retention_tombstones FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON user_data.retention_tombstones
    USING (tenant_id = NULLIF(current_setting('uad.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('uad.tenant_id', true), '')::uuid);

ALTER TABLE user_data.retention_audit_counts ENABLE ROW LEVEL SECURITY;
ALTER TABLE user_data.retention_audit_counts FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON user_data.retention_audit_counts
    USING (tenant_id = NULLIF(current_setting('uad.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('uad.tenant_id', true), '')::uuid);

-- The worker reads policy, consent and holds, and appends tombstones and
-- counts. It cannot change policies or holds, and cannot rewrite history.
GRANT USAGE ON SCHEMA user_data TO uad_retention_worker;
GRANT SELECT ON user_data.retention_policies, user_data.consents, user_data.legal_holds TO uad_retention_worker;
GRANT SELECT, INSERT ON user_data.retention_tombstones, user_data.retention_audit_counts TO uad_retention_worker;
