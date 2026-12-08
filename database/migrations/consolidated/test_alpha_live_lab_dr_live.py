"""Live PostgreSQL 16 Alpha Live-Lab 5A seeder, IngestWorkerLoop, and 4A DR drill test.

Skips cleanly when UAD_TEST_PG_DSN and UAD_TEST_PG_CONTAINER are unset;
executed by `pytest -q database/` in CI (postgres-verify.yml).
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
    name = "verify_consolidated_alpha_live_lab_dr"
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
def test_alpha_live_lab_5a_ingest_and_4a_backup_restore_tombstone_drill() -> None:
    """Run live PG 16 5A catalog seeding, IngestWorkerLoop, RLS, and 4A DR drill."""
    v = _load_verifier()
    dsn = os.environ.get("UAD_TEST_PG_DSN")
    container = os.environ.get("UAD_TEST_PG_CONTAINER")
    pg_user = os.environ.get("UAD_TEST_PG_USER", "postgres")
    root_db = v.PsqlRunner(container=container, dsn=dsn, user=pg_user)

    suffix = secrets.token_hex(6)
    src_db = f"uad_lab_src_{suffix}"
    tgt_db = f"uad_restore_test_{suffix}"
    runner_role = f"uad_lab_runner_{suffix}"
    runner_pw = "uad-dev-throwaway"

    tenant_a = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
    tenant_b = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
    device_a = "11111111-1111-4111-8111-111111111111"
    source_id = "33333333-3333-4333-8333-333333333333"

    root_db.run(f"CREATE DATABASE {src_db};")
    root_db.run(f"CREATE DATABASE {tgt_db};")
    try:
        db = root_db.on(src_db)
        for name in v.EXPECTED_FILES:
            db.run((CONSOLIDATED_DIR / name).read_text(encoding="utf-8"), single_transaction=True)

        db.run(
            f"""
            CREATE ROLE {runner_role} LOGIN PASSWORD '{runner_pw}'
                NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE NOINHERIT;
            GRANT CONNECT ON DATABASE {src_db} TO {runner_role};
            GRANT uad_ingest_writer, uad_tenant_reader, uad_catalog_reader,
                  uad_raw_envelope_reader, uad_hw_catalog_writer, uad_sw_catalog_writer,
                  uad_raw_writer, uad_raw_reader, uad_raw_redactor, uad_retention_worker
               TO {runner_role};
            SET LOCAL ROLE uad_migrator;
            INSERT INTO user_data.tenants (tenant_id) VALUES ('{tenant_a}'), ('{tenant_b}');
            INSERT INTO user_data.devices (device_id, tenant_id) VALUES ('{device_a}', '{tenant_a}');
            RESET ROLE;
            """,
            single_transaction=True,
        )

        if not dsn:
            pytest.skip("UAD_TEST_PG_DSN required for direct psycopg live-lab verification")

        import psycopg  # noqa: PLC0415

        from services.pg import (  # noqa: E402
            PgCatalogReadRepo,
            PgDurableQueue,
            PgObservationSink,
            PgProjectionWriter,
            PgTenantReadRepo,
            PgTxManager,
            stable_observation_id,
        )
        from services.runtime.live_lab import (  # noqa: E402
            IngestWorkerLoop,
            run_4a_backup_restore_tombstone_drill,
            seed_5a_synthetic_catalog,
        )

        runner_dsn = _dsn_with_credentials(dsn, src_db, runner_role, runner_pw)
        with psycopg.connect(runner_dsn) as seed_conn:
            with seed_conn.transaction():
                seed_res = seed_5a_synthetic_catalog(
                    seed_conn,
                    hw_entries=[
                        {
                            "manufacturer": "AlphaSynthSilicon",
                            "model_name": "AlphaSynthCPU 1000",
                            "category": "cpu",
                            "rights_basis": "synthetic",
                            "specs": {"cores": 8},
                        },
                        {
                            "manufacturer": "UnverifiedVendor",
                            "model_name": "QuarantinedCPU",
                            "rights_basis": "unknown",
                        },
                    ],
                    sw_entries=[
                        {
                            "publisher": "AlphaSynthSoft",
                            "product_name": "AlphaSynthAgent",
                            "version": "1.0.0",
                            "rights_basis": "cleared",
                            "terms": "MIT",
                        }
                    ],
                )
        assert seed_res["hw_inserted"] == 1
        assert seed_res["sw_inserted"] == 1
        assert seed_res["hw_quarantined"] == 1

        tx = PgTxManager(runner_dsn)
        now = datetime.now(timezone.utc)
        sink = PgObservationSink(tx, tenant_id=tenant_a)

        # Retained observation processed end-to-end via IngestWorkerLoop
        idem_keep = f"uad-idem-v1/{tenant_a}/{'a' * 64}"
        env_keep_id = stable_observation_id(idem_keep)
        sha_keep = "a" * 64
        env_keep = {
            "source_id": source_id,
            "source_record_id": "lab-keep-01",
            "observed_at": now.isoformat(),
            "ingested_at": now.isoformat(),
            "collector_version": "1.0.0",
            "schema_version": "2.0.0",
            "raw_value": {"field_name": "cpu_model", "label": "AlphaSynthCPU 1000"},
        }

        # Second observation persisted and projected before backup, then tombstoned
        idem_tomb = f"uad-idem-v1/{tenant_a}/{'b' * 64}"
        env_tomb_id = stable_observation_id(idem_tomb)
        sha_tomb = "b" * 64
        env_tomb = {
            "source_id": source_id,
            "source_record_id": "lab-tomb-02",
            "observed_at": now.isoformat(),
            "ingested_at": now.isoformat(),
            "collector_version": "1.0.0",
            "schema_version": "2.0.0",
            "raw_value": {"field_name": "cpu_model", "label": "EphemeralTombstoneCPU"},
        }

        msg_ids = sink.persist(
            [
                (
                    env_keep_id,
                    tenant_a,
                    device_a,
                    "boinc",
                    idem_keep,
                    sha_keep,
                    "col-obs-keep",
                    "00000000-0000-4000-8000-000000000011",
                    json.dumps(env_keep, sort_keys=True),
                    now.isoformat(),
                ),
                (
                    env_tomb_id,
                    tenant_a,
                    device_a,
                    "boinc",
                    idem_tomb,
                    sha_tomb,
                    "col-obs-tomb",
                    "00000000-0000-4000-8000-000000000012",
                    json.dumps(env_tomb, sort_keys=True),
                    now.isoformat(),
                ),
            ]
        )
        assert len(msg_ids) == 2

        queue = PgDurableQueue(tx, clock=lambda: now)
        writer = PgProjectionWriter(tx)
        worker = IngestWorkerLoop(
            tx,
            queue=queue,
            projection_writer=writer,
            clock=lambda: now,
        )
        # Drain the retained message via IngestWorkerLoop
        first_outcome = worker.process_one([tenant_b, tenant_a])
        assert first_outcome is not None
        assert first_outcome["status"] == "acked"
        assert first_outcome["envelope_id"] == env_keep_id

        # Lease and project ONLY into observations (no append-only history FK) for env_tomb_id
        tomb_lease = queue.lease_fair("tomb-worker", [tenant_a])
        assert tomb_lease is not None and tomb_lease.envelope_id == env_tomb_id
        tomb_obs_id = "99999999-9999-4999-8999-999999999988"
        assert queue.apply_once(
            "tomb-projector",
            tomb_lease,
            lambda active_conn: writer.write_observation(
                tenant_a,
                {
                    "observation_id": tomb_obs_id,
                    "device_id": device_a,
                    "envelope_id": env_tomb_id,
                    "source_id": source_id,
                    "source_record_id": "lab-tomb-02",
                    "observed_at": now,
                    "ingested_at": now,
                    "collector_version": "1.0.0",
                    "schema_version": "1.0.0",
                    "normalized_value": {"field_name": "cpu_model", "value": "EphemeralTombstoneCPU"},
                    "quality_state": "observed",
                },
                conn=active_conn,
            ),
        )
        assert queue.ack(tomb_lease) is True

        # Verify pre-DR tenant RLS and catalog reads
        tenant_repo = PgTenantReadRepo(tx)
        assert len(tenant_repo.list_observations(tenant_a)) == 2
        assert tenant_repo.list_observations(tenant_b) == []
        catalog_repo = PgCatalogReadRepo(tx)
        assert len(catalog_repo.list_hardware_products()) == 1
        assert len(catalog_repo.list_software_products()) == 1

        # Execute live 4A Backup/Restore/Tombstone DR drill
        cutoff = now + timedelta(minutes=1)
        drill_res = run_4a_backup_restore_tombstone_drill(
            source_db=src_db,
            target_db=tgt_db,
            operator="op-lab-release",
            independent_verifier="ver-lab-sec",
            approved_recovery_cutoff_utc=cutoff.strftime("%Y-%m-%dT%H:%M:%SZ"),
            tombstone_records=[
                {
                    "tenant_id": tenant_a,
                    "record_class": "raw_data",
                    "record_id": env_tomb_id,
                    "device_id": device_a,
                    "source_id": source_id,
                    "source_record_id": "lab-tomb-02",
                    "payload_sha256": sha_tomb,
                    "reason": "expired_ttl",
                    "effective_at": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
                }
            ],
            log_events=[
                {
                    "ts": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
                    "record_id": env_tomb_id,
                    "sql": "SELECT 1;",
                },
                {
                    "ts": (cutoff + timedelta(minutes=5)).strftime("%Y-%m-%dT%H:%M:%SZ"),
                    "record_id": env_keep_id,
                    "sql": "SELECT 1;",
                },
            ],
            tenant_a=tenant_a,
            tenant_b=tenant_b,
            dsn=dsn,
            container=container,
            pg_user=pg_user,
        )
        assert drill_res["status"] == "verified"
        assert drill_res["deleted_data_reintroduced"] is False
        assert drill_res["rls_verified"] is True
        assert drill_res["access_matrix_verified"] is True
        assert drill_res["events_blocked_by_tombstone"] == 1
        assert drill_res["events_skipped_after_cutoff"] == 1
        assert drill_res["manifest"]["verification"]["test_decrypt_verified"] is True

        # Verify retained observation survived in restored DB while tombstoned observation is gone
        obs_count = int(
            root_db.on(tgt_db).run(
                f"SET LOCAL ROLE uad_tenant_reader; "
                f"SELECT set_config('uad.tenant_id', '{tenant_a}', true); "
                f"SELECT count(*) FROM user_data.observations;"
            ).splitlines()[-1]
        )
        assert obs_count == 1
    finally:
        root_db.run(f"DROP DATABASE IF EXISTS {tgt_db} WITH (FORCE);")
        root_db.run(f"DROP DATABASE IF EXISTS {src_db} WITH (FORCE);")
        root_db.run(f"DROP ROLE IF EXISTS {runner_role};")
