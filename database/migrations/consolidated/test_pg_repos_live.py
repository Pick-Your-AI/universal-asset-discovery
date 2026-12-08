"""Live PostgreSQL 16 integration verification for services/pg repositories.

Skips cleanly when UAD_TEST_PG_DSN and UAD_TEST_PG_CONTAINER are unset.
When configured (e.g. in postgres-verify CI), creates a disposable scratch
database, applies 0000_bootstrap.sql..0012_expand_invariants.sql, provisions
a temporary non-superuser NOINHERIT runner role, seeds synthetic tenants and
catalog entries, exercises all repositories end-to-end, verifies tenant RLS
isolation and catalog isolation, and drops the scratch database in finally.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
import importlib.util
import json
import os
from pathlib import Path
import secrets
import sys
from urllib.parse import urlsplit, urlunsplit

import pytest

CONSOLIDATED_DIR = Path(__file__).resolve().parent
ROOT = CONSOLIDATED_DIR.parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
if str(ROOT / "packages") not in sys.path:
    sys.path.insert(0, str(ROOT / "packages"))

VERIFIER_PATH = CONSOLIDATED_DIR / "verify_consolidated.py"


def _load_verifier():
    name = "verify_consolidated_pg_repos_live"
    if name in sys.modules:
        return sys.modules[name]
    spec = importlib.util.spec_from_file_location(name, VERIFIER_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


def _dsn_with_credentials(dsn: str, database: str, user: str, password: str) -> str:
    if dsn.startswith(("postgres://", "postgresql://")):
        parts = urlsplit(dsn)
        host_port = parts.netloc.rsplit("@", 1)[-1]
        netloc = f"{user}:{password}@{host_port}"
        return urlunsplit((parts.scheme, netloc, "/" + database, parts.query, parts.fragment))
    return f"{dsn} dbname={database} user={user} password={password}"


@pytest.mark.skipif(
    not (os.environ.get("UAD_TEST_PG_DSN") or os.environ.get("UAD_TEST_PG_CONTAINER")),
    reason="live PostgreSQL 16 environment variable not configured",
)
def test_pg_repositories_live_postgres_16() -> None:
    """Exercise services/pg repositories against live PG 16 with forced RLS."""
    v = _load_verifier()
    dsn = os.environ.get("UAD_TEST_PG_DSN")
    container = os.environ.get("UAD_TEST_PG_CONTAINER")
    root_db = v.PsqlRunner(
        container=container,
        dsn=dsn,
        user=os.environ.get("UAD_TEST_PG_USER", "postgres"),
    )

    suffix = secrets.token_hex(6)
    scratch_db = f"uad_pg_repos_{suffix}"
    runner_role = f"uad_live_runner_{suffix}"
    runner_pw = "uad-test-throwaway"

    tenant_a = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
    tenant_b = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
    device_a = "11111111-1111-4111-8111-111111111111"
    source_id = "33333333-3333-4333-8333-333333333333"
    enrollment_a = "44444444-4444-4444-8444-444444444444"
    issuer_a = "55555555-5555-4555-8555-555555555555"
    sw_prod_id = "66666666-6666-4666-8666-666666666666"
    sw_ed_id = "77777777-7777-4777-8777-777777777777"
    sw_rel_id = "88888888-8888-4888-8888-888888888888"

    root_db.run(f"CREATE DATABASE {scratch_db};")
    try:
        db = root_db.on(scratch_db)
        for name in v.EXPECTED_FILES:
            db.run((CONSOLIDATED_DIR / name).read_text(encoding="utf-8"), single_transaction=True)

        db.run(
            f"""
            CREATE ROLE {runner_role} LOGIN PASSWORD '{runner_pw}'
                NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE NOINHERIT;
            GRANT CONNECT ON DATABASE {scratch_db} TO {runner_role};
            GRANT uad_ingest_writer, uad_tenant_reader, uad_catalog_reader,
                  uad_raw_writer, uad_raw_reader, uad_raw_redactor, uad_retention_worker
               TO {runner_role};
            """,
            single_transaction=True,
        )

        # Seed synthetic tenants, devices, enrollment/credential, and shared catalogs as uad_migrator.
        evidence_json = json.dumps(
            [
                {
                    "kind": "publisher_document",
                    "source": "synthetic-catalog-spec",
                    "retrieved_at": "2026-01-01T00:00:00Z",
                    "rights": "synthetic",
                }
            ]
        )
        db.run(
            f"""
            SET LOCAL ROLE uad_migrator;
            INSERT INTO user_data.tenants (tenant_id) VALUES ('{tenant_a}'), ('{tenant_b}');
            INSERT INTO user_data.devices (device_id, tenant_id) VALUES ('{device_a}', '{tenant_a}');
            INSERT INTO user_data.enrollments (
                tenant_id, enrollment_id, device_id, collector_type, status,
                token_digest, issued_by, issued_at, expires_at, redeemed_at, redeemed_device_id
            ) VALUES (
                '{tenant_a}', '{enrollment_a}', '{device_a}', 'boinc', 'redeemed',
                '{ "d" * 64 }', '{issuer_a}', now() - interval '1 hour',
                now() + interval '1 day', now() - interval '30 minutes', '{device_a}'
            );
            INSERT INTO user_data.collector_credentials (
                tenant_id, credential_id, enrollment_id, scopes, not_before, expires_at
            ) VALUES (
                '{tenant_a}', 'cred-live-01', '{enrollment_a}', ARRAY['ingest:write'],
                now() - interval '1 hour', now() + interval '1 day'
            );
            INSERT INTO hardware_catalog.vendors (vendor_id, name, evidence)
            VALUES ('uad-hw-ven:example', 'ExampleSilicon', '{evidence_json}'::jsonb);
            INSERT INTO hardware_catalog.products (product_id, vendor_id, category, title, evidence)
            VALUES ('uad-hw-prod:example-cpu', 'uad-hw-ven:example', 'cpu', 'Example CPU 9000', '{evidence_json}'::jsonb);
            INSERT INTO hardware_catalog.revisions (revision_id, product_id, revision_label, revision_status, evidence)
            VALUES ('uad-hw-rev:example-cpu-r1', 'uad-hw-prod:example-cpu', 'R1', 'evidenced', '{evidence_json}'::jsonb);
            INSERT INTO software_catalog.software_products (
                product_id, publisher, product_name, family, source_id, source_record_id
            ) VALUES (
                '{sw_prod_id}', 'ExampleSoft', 'ExampleAgent', 'runtime', 'synthetic', 'sw-prod-1'
            );
            INSERT INTO software_catalog.software_editions (
                edition_id, product_id, edition_name, source_id, source_record_id
            ) VALUES (
                '{sw_ed_id}', '{sw_prod_id}', 'Standard', 'synthetic', 'sw-ed-1'
            );
            INSERT INTO software_catalog.software_release_versions (
                release_id, edition_id, version, version_scheme, source_id, source_record_id
            ) VALUES (
                '{sw_rel_id}', '{sw_ed_id}', '1.2.3', 'semver', 'synthetic', 'sw-rel-1'
            );
            RESET ROLE;
            """,
            single_transaction=True,
        )

        if not dsn:
            pytest.skip("UAD_TEST_PG_DSN required for direct psycopg repository driver test")

        import psycopg  # noqa: PLC0415

        from services.api.auth.identity import PrincipalType  # noqa: E402
        from services.pg import (  # noqa: E402
            PgCatalogReadRepo,
            PgCollectorCredentialStore,
            PgDurableQueue,
            PgObservationSink,
            PgProjectionWriter,
            PgRetentionRepo,
            PgRole,
            PgTenantReadRepo,
            PgTxManager,
            stable_observation_id,
        )

        runner_dsn = _dsn_with_credentials(dsn, scratch_db, runner_role, runner_pw)
        tx = PgTxManager(runner_dsn)
        now = datetime.now(timezone.utc)

        # 1. PgObservationSink: raw_envelopes -> raw_receipts -> outbox
        sink = PgObservationSink(tx, tenant_id=tenant_a)
        idem_key = f"uad-idem-v1/{tenant_a}/{'a' * 64}"
        env_id = stable_observation_id(idem_key)
        sha = "e" * 64
        envelope = {
            "source_id": source_id,
            "source_record_id": "live-rec-1",
            "observed_at": now.isoformat(),
            "ingested_at": now.isoformat(),
            "collector_version": "1.0.0",
            "schema_version": "1.0.0",
            "raw_value": {"label": "Example CPU 9000"},
        }
        assert sink.stored_digests([idem_key]) == {}
        msg_ids = sink.persist(
            [
                (
                    env_id,
                    tenant_a,
                    device_a,
                    "boinc",
                    idem_key,
                    sha,
                    "col-obs-1",
                    "00000000-0000-4000-8000-000000000001",
                    json.dumps(envelope, sort_keys=True),
                    now.isoformat(),
                )
            ]
        )
        assert len(msg_ids) == 1
        assert sink.count() == 1
        assert sink.stored_digests([idem_key]) == {idem_key: sha}

        # 2. PgDurableQueue: lease_fair + apply_once + PgProjectionWriter + ack
        queue = PgDurableQueue(tx, clock=lambda: now)
        leased = queue.lease_fair("live-worker-1", [tenant_b, tenant_a])
        assert leased is not None and leased.tenant_id == tenant_a and leased.envelope_id == env_id
        leased = queue.renew(leased)

        writer = PgProjectionWriter(tx)
        obs_id = "99999999-9999-4999-8999-999999999991"
        hist_id = "99999999-9999-4999-8999-999999999992"
        inst_id = "99999999-9999-4999-8999-999999999993"
        var_id = "99999999-9999-4999-8999-999999999994"

        def project(active_conn) -> None:
            writer.write_observation(
                tenant_a,
                {
                    "observation_id": obs_id,
                    "device_id": device_a,
                    "envelope_id": env_id,
                    "source_id": source_id,
                    "source_record_id": "live-rec-1",
                    "observed_at": now,
                    "ingested_at": now,
                    "collector_version": "1.0.0",
                    "schema_version": "1.0.0",
                    "normalized_value": {"field_name": "cpu_model", "value": "Example CPU 9000"},
                    "quality_state": "observed",
                    "catalog_subject_id": "uad-hw-prod:example-cpu",
                    "catalog_kind": "hardware_catalog",
                },
                conn=active_conn,
            )
            writer.write_observation_history(
                tenant_a,
                {
                    "history_id": hist_id,
                    "device_id": device_a,
                    "attribute": "cpu_model",
                    "source_id": source_id,
                    "source_record_id": "live-rec-1",
                    "revision": 1,
                    "envelope_id": env_id,
                    "observed_at": now,
                    "ingested_at": now,
                    "value": {"value": "Example CPU 9000"},
                    "collector_version": "1.0.0",
                },
                conn=active_conn,
            )
            writer.write_observation_history_monthly(
                tenant_a,
                {
                    "history_id": hist_id,
                    "device_id": device_a,
                    "attribute": "cpu_model",
                    "source_id": source_id,
                    "source_record_id": "live-rec-1",
                    "revision": 1,
                    "envelope_id": env_id,
                    "observed_at": now,
                    "ingested_at": now,
                    "value": {"value": "Example CPU 9000"},
                    "collector_version": "1.0.0",
                },
                conn=active_conn,
            )
            writer.write_device_identifier(
                tenant_a,
                {
                    "device_id": device_a,
                    "namespace": "hostname",
                    "identifier": "synthetic-live-host",
                    "source_id": source_id,
                    "first_seen_at": now,
                },
                conn=active_conn,
            )
            writer.write_device_variable(
                tenant_a,
                {
                    "variable_event_id": var_id,
                    "device_id": device_a,
                    "name": "cpu_cores",
                    "value": 8,
                    "envelope_id": env_id,
                    "observed_at": now,
                    "ingested_at": now,
                },
                conn=active_conn,
            )
            writer.write_software_installation(
                tenant_a,
                {
                    "installation_id": inst_id,
                    "device_id": device_a,
                    "envelope_id": env_id,
                    "source_id": source_id,
                    "source_record_id": "live-sw-1",
                    "observed_at": now,
                    "ingested_at": now,
                    "collector_version": "1.0.0",
                    "normalized_value": {"name": "ExampleAgent"},
                },
                conn=active_conn,
            )

        assert queue.apply_once("live-projector", leased, project) is True
        assert queue.apply_once("live-projector", leased, project) is False
        assert queue.ack(leased) is True
        assert queue.counts(tenant_id=tenant_a) == {"ready": 0, "leased": 0, "done": 1, "dead": 0, "receipts": 1}

        # 3. PgCollectorCredentialStore
        cred_store = PgCollectorCredentialStore(tx, tenant_id=tenant_a, clock=lambda: now)
        cred_rec = cred_store.lookup("cred-live-01")
        assert cred_rec is not None
        assert cred_rec.principal_type == PrincipalType.COLLECTOR_SERVICE
        assert cred_rec.tenant_id == tenant_a
        assert cred_rec.device_id == device_a
        assert cred_rec.revoked is False

        # 4. PgTenantReadRepo & RLS tenant isolation (A vs B vs unset)
        tenant_repo = PgTenantReadRepo(tx)
        assert len(tenant_repo.list_devices(tenant_a)) == 1
        assert len(tenant_repo.list_observations(tenant_a, device_id=device_a)) == 1
        assert len(tenant_repo.list_installations(tenant_a)) == 1
        assert len(tenant_repo.history_as_of(tenant_a, device_a, now + timedelta(seconds=1), now + timedelta(seconds=1))) == 1
        assert len(tenant_repo.history_between(tenant_a, device_a, now - timedelta(minutes=5), now + timedelta(minutes=5))) == 1
        assert len(tenant_repo.search_private(tenant_a, "synthetic-live")) >= 1
        assert len(tenant_repo.list_enrollments(tenant_a)) == 1

        # Tenant B sees 0 Tenant A rows
        assert tenant_repo.list_devices(tenant_b) == []
        assert tenant_repo.list_observations(tenant_b) == []
        assert tenant_repo.list_installations(tenant_b) == []
        assert tenant_repo.search_private(tenant_b, "synthetic-live") == []

        # Unset uad.tenant_id under uad_tenant_reader sees 0 rows
        with psycopg.connect(runner_dsn) as raw_conn:
            with raw_conn.transaction():
                with raw_conn.cursor() as cur:
                    cur.execute("SET LOCAL ROLE uad_tenant_reader")
                    cur.execute("SELECT set_config('uad.tenant_id', '', true)")
                    cur.execute("SELECT count(*) FROM user_data.observations")
                    assert cur.fetchone()[0] == 0

        # 5. PgCatalogReadRepo: sees catalog rows and refuses user_data
        catalog_repo = PgCatalogReadRepo(tx)
        assert len(catalog_repo.list_hardware_products()) == 1
        assert len(catalog_repo.list_hardware_revisions("uad-hw-prod:example-cpu")) == 1
        assert len(catalog_repo.list_software_products()) == 1
        assert len(catalog_repo.list_software_releases(sw_prod_id)) == 1
        assert len(catalog_repo.search_catalog("Example")) == 2

        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            with tx.transaction(PgRole.UAD_CATALOG_READER) as cat_conn:
                with cat_conn.cursor() as cur:
                    cur.execute("SELECT count(*) FROM user_data.devices")

        # 6. PgRetentionRepo
        retention_repo = PgRetentionRepo(tx)
        assert retention_repo.list_policies(tenant_a) == []
        retention_repo.record_tombstone(
            tenant_a,
            tombstone_id="99999999-9999-4999-8999-999999999995",
            record_class="raw_data",
            record_id=env_id,
            payload_sha256=sha,
            reason="expired_ttl",
            effective_at=now,
        )
        assert len(retention_repo.list_tombstones(tenant_a)) == 1
    finally:
        root_db.run(f"DROP DATABASE IF EXISTS {scratch_db} WITH (FORCE);")
        root_db.run(f"DROP ROLE IF EXISTS {runner_role};")
