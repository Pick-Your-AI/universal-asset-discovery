-- Software catalog product/edition/release/platform/package/license evidence
-- for UAD-E14-WP04-T01 (#1017). Target: PostgreSQL 16.
-- Applies on top of migration 0001 (schemas and roles) as a superuser in one
-- transaction (psql --single-transaction -v ON_ERROR_STOP=1).
-- Rollback: software_catalog_tables_rollback.sql.
--
-- Path note: the work-item path db/software_catalog/tables/ maps to
-- database/software_catalog/tables/ (repo convention: zero top-level db/).
--
-- Catalog tables describe products, never units: no tenant ids, device ids,
-- serials or raw payloads. Installations remain in user_data.

-- ---------------------------------------------------------------------------
-- 1. Products, ecosystem-scoped aliases and editions
-- ---------------------------------------------------------------------------
CREATE TABLE software_catalog.software_products (
    product_id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    publisher text NOT NULL,
    product_name text NOT NULL,
    family text NULL,
    lifecycle_state text NOT NULL DEFAULT 'unknown'
        CHECK (lifecycle_state IN ('active', 'eol', 'preview', 'unknown')),
    verification_state text NOT NULL DEFAULT 'unverified'
        CHECK (verification_state IN ('verified', 'unverified', 'unknown')),
    source_id text NOT NULL,
    source_record_id text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT software_products_identity
        UNIQUE NULLS NOT DISTINCT (publisher, product_name, family)
);

-- Aliases are scoped to an ecosystem: the same alias string in different
-- ecosystems stays a distinct row (ecosystem semantics are never merged).
CREATE TABLE software_catalog.software_product_aliases (
    product_id uuid NOT NULL REFERENCES software_catalog.software_products (product_id) ON DELETE CASCADE,
    ecosystem text NOT NULL CHECK (length(ecosystem) >= 1),
    alias text NOT NULL CHECK (length(alias) >= 1),
    PRIMARY KEY (product_id, ecosystem, alias)
);

CREATE TABLE software_catalog.software_editions (
    edition_id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    product_id uuid NOT NULL REFERENCES software_catalog.software_products (product_id) ON DELETE CASCADE,
    edition_name text NOT NULL CHECK (length(edition_name) >= 1),
    verification_state text NOT NULL DEFAULT 'unverified'
        CHECK (verification_state IN ('verified', 'unverified', 'unknown')),
    source_id text NOT NULL,
    source_record_id text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT software_editions_identity UNIQUE (product_id, edition_name)
);

-- ---------------------------------------------------------------------------
-- 2. Releases: version, version scheme and build
-- ---------------------------------------------------------------------------
CREATE TABLE software_catalog.software_release_versions (
    release_id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    edition_id uuid NOT NULL REFERENCES software_catalog.software_editions (edition_id) ON DELETE CASCADE,
    version text NOT NULL CHECK (length(version) >= 1),
    version_scheme text NOT NULL DEFAULT 'unknown'
        CHECK (version_scheme IN ('semver', 'calver', 'custom', 'unknown')),
    build text NULL,
    release_date date NULL,
    lifecycle_state text NOT NULL DEFAULT 'unknown'
        CHECK (lifecycle_state IN ('active', 'eol', 'preview', 'unknown')),
    verification_state text NOT NULL DEFAULT 'unverified'
        CHECK (verification_state IN ('verified', 'unverified', 'unknown')),
    source_id text NOT NULL,
    source_record_id text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    -- The same version string under a different scheme is a different fact.
    CONSTRAINT software_release_versions_identity
        UNIQUE NULLS NOT DISTINCT (edition_id, version_scheme, version, build)
);

CREATE TABLE software_catalog.software_release_platforms (
    release_id uuid NOT NULL REFERENCES software_catalog.software_release_versions (release_id) ON DELETE CASCADE,
    platform text NOT NULL CHECK (length(platform) >= 1),
    architecture text NOT NULL CHECK (length(architecture) >= 1),
    PRIMARY KEY (release_id, platform, architecture)
);

-- ---------------------------------------------------------------------------
-- 3. Packages (package identifiers/managers via canonical PURL)
-- ---------------------------------------------------------------------------
CREATE TABLE software_catalog.software_packages (
    package_id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    release_id uuid NOT NULL REFERENCES software_catalog.software_release_versions (release_id) ON DELETE CASCADE,
    package_type text NOT NULL CHECK (length(package_type) >= 1),
    namespace text NULL,
    name text NOT NULL CHECK (length(name) >= 1),
    version text NULL,
    qualifiers jsonb NOT NULL DEFAULT '{}'::jsonb,
    canonical_purl text NOT NULL CHECK (length(canonical_purl) >= 4),
    verification_state text NOT NULL DEFAULT 'unverified'
        CHECK (verification_state IN ('verified', 'unverified', 'unknown')),
    source_id text NOT NULL,
    source_record_id text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT software_packages_qualifiers_object CHECK (jsonb_typeof(qualifiers) = 'object'),
    CONSTRAINT software_packages_qualifiers_no_unit_data CHECK (NOT jsonb_path_exists(qualifiers,
        'lax $.** ? (exists(@.serial_number) || exists(@.device_id) || exists(@.tenant_id) || exists(@.raw_payload))')),
    -- Synthetic package collisions are blocked by canonical identity.
    CONSTRAINT software_packages_canonical_purl_unique UNIQUE (canonical_purl)
);

-- ---------------------------------------------------------------------------
-- 4. License evidence (SPDX ids, LicenseRefs, multi-license, unknown state)
-- ---------------------------------------------------------------------------
CREATE TABLE software_catalog.software_licenses (
    license_id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    spdx_id text NULL,
    name text NOT NULL CHECK (length(name) >= 1),
    license_ref text NULL,
    CONSTRAINT software_licenses_spdx_or_ref CHECK (spdx_id IS NOT NULL OR license_ref IS NOT NULL),
    CONSTRAINT software_licenses_identity UNIQUE NULLS NOT DISTINCT (spdx_id, license_ref)
);

CREATE TABLE software_catalog.software_release_licenses (
    release_license_id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    release_id uuid NOT NULL REFERENCES software_catalog.software_release_versions (release_id) ON DELETE CASCADE,
    license_id uuid NULL REFERENCES software_catalog.software_licenses (license_id) ON DELETE RESTRICT,
    license_expression text NULL,
    license_state text NOT NULL
        CHECK (license_state IN ('declared', 'inferred', 'unknown', 'unresolved')),
    evidence_source_id text NOT NULL,
    evidence_source_record_id text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    -- One evidence row per (release, license, expression); unknown/unresolved
    -- states are valid rows with NULL license_id and NULL license_expression.
    CONSTRAINT software_release_licenses_identity
        UNIQUE NULLS NOT DISTINCT (release_id, license_id, license_expression)
);

-- ---------------------------------------------------------------------------
-- 5. Grants (least privilege; extends migration 0001)
-- ---------------------------------------------------------------------------
GRANT SELECT, INSERT, UPDATE ON
    software_catalog.software_products,
    software_catalog.software_product_aliases,
    software_catalog.software_editions,
    software_catalog.software_release_versions,
    software_catalog.software_release_platforms,
    software_catalog.software_packages,
    software_catalog.software_licenses,
    software_catalog.software_release_licenses
TO uad_sw_catalog_writer;

GRANT SELECT ON
    software_catalog.software_products,
    software_catalog.software_product_aliases,
    software_catalog.software_editions,
    software_catalog.software_release_versions,
    software_catalog.software_release_platforms,
    software_catalog.software_packages,
    software_catalog.software_licenses,
    software_catalog.software_release_licenses
TO uad_catalog_reader, uad_tenant_reader;
