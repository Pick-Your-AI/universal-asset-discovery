-- Deterministic synthetic seed for the indexing measurements (UAD-E14-WP07-T01).
-- Variables: :tenants :devices :per_device :catalog. No random(): every id is md5-derived.
INSERT INTO user_data.tenants (tenant_id)
SELECT md5('t' || t)::uuid FROM generate_series(1, :tenants) t;

INSERT INTO user_data.devices (device_id, tenant_id)
SELECT md5('d' || t || '-' || d)::uuid, md5('t' || t)::uuid
  FROM generate_series(1, :tenants) t, generate_series(1, :devices) d;

INSERT INTO user_data.raw_envelopes (envelope_id, tenant_id, device_id, source_id, source_record_id, observed_at,
    ingested_at, collector_version, schema_version, raw_value, payload_sha256)
SELECT md5('e' || t || '-' || d || '-' || i)::uuid, md5('t' || t)::uuid, md5('d' || t || '-' || d)::uuid, md5('s')::uuid,
       'r-' || d || '-' || i,
       timestamptz '2026-01-01T00:00:00Z' + i * interval '1 hour' + d * interval '1 minute',
       timestamptz '2026-01-01T00:00:01Z' + i * interval '1 hour' + d * interval '1 minute',
       'fixture-1', '1.0.0', jsonb_build_object('i', i), md5('p' || t || d || i) || md5('q' || t || d || i)
  FROM generate_series(1, :tenants) t, generate_series(1, :devices) d, generate_series(1, :per_device) i;

INSERT INTO user_data.observations (observation_id, tenant_id, device_id, envelope_id, source_id, source_record_id,
    observed_at, ingested_at, collector_version, schema_version, normalized_value, catalog_id, match_confidence,
    quality_state)
SELECT md5('o' || t || '-' || d || '-' || i)::uuid, md5('t' || t)::uuid, md5('d' || t || '-' || d)::uuid,
       md5('e' || t || '-' || d || '-' || i)::uuid, md5('s')::uuid, 'r-' || d || '-' || i,
       timestamptz '2026-01-01T00:00:00Z' + i * interval '1 hour' + d * interval '1 minute',
       timestamptz '2026-01-01T00:00:01Z' + i * interval '1 hour' + d * interval '1 minute',
       'fixture-1', '1.0.0', jsonb_build_object('kind', 'cpu', 'i', i),
       CASE WHEN i % 10 = 0 THEN md5('c' || (d % 25))::uuid END,
       CASE WHEN i % 10 = 0 THEN 0.9 END, 'observed'
  FROM generate_series(1, :tenants) t, generate_series(1, :devices) d, generate_series(1, :per_device) i;

INSERT INTO user_data.software_installations
SELECT md5('t' || t)::uuid, md5('si' || t || '-' || d || '-' || i)::uuid, md5('d' || t || '-' || d)::uuid,
       md5('e' || t || '-' || d || '-' || i)::uuid, md5('s')::uuid, 'pkg-' || (i % 15),
       timestamptz '2026-01-01T00:00:00Z' + i * interval '1 hour', timestamptz '2026-01-01T00:00:01Z' + i * interval '1 hour',
       'fixture-1', '1.0.0', jsonb_build_object('name', 'pkg-' || (i % 15)), NULL, NULL
  FROM generate_series(1, :tenants) t, generate_series(1, :devices) d, generate_series(1, :per_device / 2) i;

INSERT INTO user_data.device_variables
SELECT md5('t' || t)::uuid, md5('dv' || t || '-' || d || '-' || i)::uuid, md5('d' || t || '-' || d)::uuid,
       CASE WHEN i % 2 = 0 THEN 'boinc.ncpus' ELSE 'boinc.mem' END, to_jsonb(i),
       md5('e' || t || '-' || d || '-' || i)::uuid,
       timestamptz '2026-01-01T00:00:00Z' + i * interval '1 hour', timestamptz '2026-01-01T00:00:01Z' + i * interval '1 hour'
  FROM generate_series(1, :tenants) t, generate_series(1, :devices) d, generate_series(1, :per_device / 2) i;

INSERT INTO hardware_catalog.vendors VALUES ('uad-hw-ven:example', 'Example Manufacturer',
    '[{"kind": "publisher_document", "source": "synthetic", "rights": "synthetic", "retrieved_at": "2026-01-01T00:00:00Z"}]');
INSERT INTO hardware_catalog.products
SELECT 'uad-hw-prod:p-' || n, 'uad-hw-ven:example', 'cpu', 'Example CPU ' || n,
       '[{"kind": "publisher_document", "source": "synthetic", "rights": "synthetic", "retrieved_at": "2026-01-01T00:00:00Z"}]'
  FROM generate_series(1, :catalog) n;
INSERT INTO hardware_catalog.identifiers
SELECT 'uad-hw-idf:p-' || n, 'uad-hw-prod:p-' || n, NULL, 'pci', 'ffff:' || lpad(to_hex(n), 4, '0'),
       '[{"kind": "publisher_document", "source": "synthetic", "rights": "synthetic", "retrieved_at": "2026-01-01T00:00:00Z"}]'
  FROM generate_series(1, :catalog) n;
INSERT INTO hardware_catalog.specifications
SELECT 'uad-hw-spec:p-' || n || '-' || s, 'uad-hw-prod:p-' || n, NULL, s, n, 'count', 'published',
       '[{"kind": "publisher_document", "source": "synthetic", "rights": "synthetic", "retrieved_at": "2026-01-01T00:00:00Z"}]'
  FROM generate_series(1, :catalog) n, unnest(ARRAY['cores', 'threads']) s;

INSERT INTO software_catalog.software_products (product_id, publisher, product_name, source_id, source_record_id)
SELECT md5('sp' || n)::uuid, 'Example Publisher', 'Example App ' || n, 'synthetic', 'prod-' || n
  FROM generate_series(1, :catalog) n;
INSERT INTO software_catalog.software_editions (edition_id, product_id, edition_name, source_id, source_record_id)
SELECT md5('se' || n)::uuid, md5('sp' || n)::uuid, 'standard', 'synthetic', 'ed-' || n FROM generate_series(1, :catalog) n;
INSERT INTO software_catalog.software_release_versions (release_id, edition_id, version, source_id, source_record_id)
SELECT md5('sr' || n)::uuid, md5('se' || n)::uuid, '1.0.0', 'synthetic', 'rel-' || n FROM generate_series(1, :catalog) n;
INSERT INTO software_catalog.software_packages (package_id, release_id, package_type, name, version, canonical_purl,
    source_id, source_record_id)
SELECT md5('pk' || n || '-' || k)::uuid, md5('sr' || n)::uuid, 'generic', 'example-' || n, '1.0.0',
       'pkg:generic/example-' || n || '@1.0.0' || CASE WHEN k = 1 THEN '' ELSE '#part' || k END,
       'synthetic', 'pkg-' || n || '-' || k
  FROM generate_series(1, :catalog) n, generate_series(1, 3) k;
