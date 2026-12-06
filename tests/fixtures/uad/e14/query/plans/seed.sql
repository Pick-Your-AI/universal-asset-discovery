-- Deterministic synthetic seed for the read-path benchmark (UAD-E14-WP10-T01).
-- No random(): ids are md5-derived. 10 tenants x 40 devices; tenant 3 also has
-- the device "big" with 3,000 installations from one inventory snapshot, all
-- observed at the same instant.
INSERT INTO user_data.tenants (tenant_id) SELECT md5('t' || t)::uuid FROM generate_series(1, 10) t;
INSERT INTO user_data.devices (device_id, tenant_id)
SELECT md5('d' || t || '-' || d)::uuid, md5('t' || t)::uuid FROM generate_series(1, 10) t, generate_series(1, 40) d;
INSERT INTO user_data.devices (device_id, tenant_id) VALUES (md5('big')::uuid, md5('t3')::uuid);

INSERT INTO user_data.raw_envelopes (envelope_id, tenant_id, device_id, source_id, source_record_id, observed_at,
    ingested_at, collector_version, schema_version, raw_value, payload_sha256)
SELECT md5('e' || t || '-' || d || '-' || i)::uuid, md5('t' || t)::uuid, md5('d' || t || '-' || d)::uuid, md5('s')::uuid,
       'r-' || d || '-' || i, timestamptz '2026-01-01T00:00:00Z' + i * interval '1 hour' + d * interval '1 minute',
       timestamptz '2026-01-01T00:00:01Z' + i * interval '1 hour' + d * interval '1 minute', 'fixture-1', '1.0.0',
       jsonb_build_object('i', i), md5('p' || t || d || i) || md5('q' || t || d || i)
  FROM generate_series(1, 10) t, generate_series(1, 40) d, generate_series(1, 60) i;
INSERT INTO user_data.raw_envelopes (envelope_id, tenant_id, device_id, source_id, source_record_id, observed_at,
    ingested_at, collector_version, schema_version, raw_value, payload_sha256)
VALUES (md5('big-snapshot')::uuid, md5('t3')::uuid, md5('big')::uuid, md5('s')::uuid, 'big-inventory-1',
        '2026-03-01T00:00:00Z', '2026-03-01T00:00:05Z', 'fixture-1', '1.0.0', '{"inventory": "synthetic"}',
        md5('big-a') || md5('big-b'));

INSERT INTO user_data.observation_history
SELECT md5('t' || t)::uuid, md5('h' || t || '-' || d || '-' || i)::uuid, md5('d' || t || '-' || d)::uuid,
       CASE WHEN i % 2 = 0 THEN 'cpu.load' ELSE 'cpu.temp' END, md5('s')::uuid, 'h-' || d || '-' || i, 1, NULL,
       md5('e' || t || '-' || d || '-' || i)::uuid,
       timestamptz '2026-01-01T00:00:00Z' + i * interval '1 hour' + d * interval '1 minute',
       timestamptz '2026-01-01T00:00:01Z' + i * interval '1 hour' + d * interval '1 minute',
       to_jsonb(i), 'fixture-1', '1.0.0'
  FROM generate_series(1, 10) t, generate_series(1, 40) d, generate_series(1, 60) i;

-- High-cardinality timeline: 3,000 cpu.load readings of device "big", one a minute.
INSERT INTO user_data.observation_history
SELECT md5('t3')::uuid, md5('h-big-' || k)::uuid, md5('big')::uuid, 'cpu.load', md5('s')::uuid, 'big-h-' || k, 1, NULL,
       md5('big-snapshot')::uuid, timestamptz '2026-02-01T00:00:00Z' + k * interval '1 minute',
       timestamptz '2026-02-01T00:00:02Z' + k * interval '1 minute', to_jsonb(k % 100), 'fixture-1', '1.0.0'
  FROM generate_series(1, 3000) k;

INSERT INTO user_data.software_installations
SELECT md5('t' || t)::uuid, md5('si' || t || '-' || d || '-' || k)::uuid, md5('d' || t || '-' || d)::uuid,
       md5('e' || t || '-' || d || '-' || k)::uuid, md5('s')::uuid, 'pkg-' || k,
       timestamptz '2026-01-01T00:00:00Z' + k * interval '1 hour', timestamptz '2026-01-01T00:00:01Z' + k * interval '1 hour',
       'fixture-1', '1.0.0', jsonb_build_object('name', 'pkg-' || k),
       CASE WHEN k % 5 = 0 THEN md5('rel' || (k % 7))::uuid END, CASE WHEN k % 5 = 0 THEN 0.9 END
  FROM generate_series(1, 10) t, generate_series(1, 40) d, generate_series(1, 30) k;
INSERT INTO user_data.software_installations
SELECT md5('t3')::uuid, md5('si-big-' || k)::uuid, md5('big')::uuid, md5('big-snapshot')::uuid, md5('s')::uuid,
       'big-pkg-' || k, '2026-03-01T00:00:00Z', '2026-03-01T00:00:05Z', 'fixture-1', '1.0.0',
       jsonb_build_object('name', 'big-pkg-' || k),
       CASE WHEN k % 3 = 0 THEN md5('rel' || (k % 7))::uuid END, CASE WHEN k % 3 = 0 THEN 0.9 END
  FROM generate_series(1, 3000) k;

INSERT INTO hardware_catalog.vendors VALUES ('uad-hw-ven:example', 'Example Manufacturer',
    '[{"kind": "publisher_document", "source": "synthetic", "rights": "synthetic", "retrieved_at": "2026-01-01T00:00:00Z"}]');
INSERT INTO hardware_catalog.products
SELECT 'uad-hw-prod:p-' || n, 'uad-hw-ven:example', 'cpu', 'Example CPU ' || n,
       '[{"kind": "publisher_document", "source": "synthetic", "rights": "synthetic", "retrieved_at": "2026-01-01T00:00:00Z"}]'
  FROM generate_series(1, 2000) n;
INSERT INTO hardware_catalog.identifiers
SELECT 'uad-hw-idf:p-' || n, 'uad-hw-prod:p-' || n, NULL, 'pci', 'ffff:' || lpad(to_hex(n), 4, '0'),
       '[{"kind": "publisher_document", "source": "synthetic", "rights": "synthetic", "retrieved_at": "2026-01-01T00:00:00Z"}]'
  FROM generate_series(1, 2000) n;
