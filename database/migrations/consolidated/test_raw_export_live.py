"""Live PostgreSQL 16 verification for AsyncRawExportService and OutboxQueueRelay.

Skips cleanly when UAD_TEST_PG_DSN and UAD_TEST_PG_CONTAINER are unset.
Applies 0000_bootstrap.sql..0012_expand_invariants.sql in a disposable scratch
database, creates a non-superuser NOINHERIT runner granted
``uad_ingest_writer, uad_tenant_reader, uad_raw_envelope_reader``, ingests
synthetic tenant A & B envelopes plus a second subject inside tenant A, verifies
RLS, role separation, and subject-scoped raw export for
``AsyncRawExportService`` and ``uad_tenant_reader``, exercises
``OutboxQueueRelay`` end-to-end (lease -> process -> ack -> dead-letter), and
drops the scratch database and runner role in ``finally``.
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
    name = "verify_consolidated_raw_export_live"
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


def _export(service, principal, request):
    """Submit and run one raw export through the async-only worker path."""
    from services.runtime.raw_export import RawExportWorker  # noqa: PLC0415

    worker = RawExportWorker(service)
    return worker.run_job(worker.submit_job(principal, request))


@pytest.mark.skipif(
    not (os.environ.get("UAD_TEST_PG_DSN") or os.environ.get("UAD_TEST_PG_CONTAINER")),
    reason="live PostgreSQL 16 environment variable not configured",
)
def test_raw_export_and_queue_relay_live_postgres_16() -> None:
    """Exercise AsyncRawExportService and OutboxQueueRelay against live PG 16."""
    v = _load_verifier()
    dsn = os.environ.get("UAD_TEST_PG_DSN")
    container = os.environ.get("UAD_TEST_PG_CONTAINER")
    root_db = v.PsqlRunner(
        container=container,
        dsn=dsn,
        user=os.environ.get("UAD_TEST_PG_USER", "postgres"),
    )

    suffix = secrets.token_hex(6)
    scratch_db = f"uad_raw_export_{suffix}"
    runner_role = f"uad_raw_export_runner_{suffix}"
    runner_pw = "uad-test-throwaway"

    tenant_a = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
    tenant_b = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
    device_a = "11111111-1111-4111-8111-111111111111"
    device_b = "22222222-2222-4222-8222-222222222222"
    device_b_in_a = "22222222-2222-4222-8222-2222222222b1"
    source_id = "33333333-3333-4333-8333-333333333333"
    # Opaque IdP subjects, bound to member UUIDs exactly as the runtime does.
    subject_a = "synthetic-subject-alpha-01"
    subject_b = "synthetic-subject-beta-01"
    member_a = "11111111-1111-4111-8111-1111111111a1"
    member_b = "22222222-2222-4222-8222-2222222222b2"
    member_b_in_a = "22222222-2222-4222-8222-2222222222b3"
    subject_member_map = {subject_a: member_a, subject_b: member_b}
    req_id = "ffffffff-ffff-4fff-8fff-ffffffffffff"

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
            GRANT uad_ingest_writer, uad_tenant_reader, uad_raw_envelope_reader, uad_raw_reader
               TO {runner_role};
            """,
            single_transaction=True,
        )

        db.run(
            f"""
            SET LOCAL ROLE uad_migrator;
            INSERT INTO user_data.tenants (tenant_id) VALUES ('{tenant_a}'), ('{tenant_b}');
            INSERT INTO user_data.devices (device_id, tenant_id) VALUES
                ('{device_a}', '{tenant_a}'),
                ('{device_b_in_a}', '{tenant_a}'),
                ('{device_b}', '{tenant_b}');
            INSERT INTO user_data.tenant_members (tenant_id, member_id, role, effective_from) VALUES
                ('{tenant_a}', '{member_a}', 'member', now() - interval '1 day'),
                ('{tenant_a}', '{member_b}', 'member', now() - interval '1 day'),
                ('{tenant_b}', '{member_b}', 'member', now() - interval '1 day');
            -- Subject A and subject B share tenant A; each owns one device, and
            -- subject B is also a shared user of device A (grants no raw rows).
            INSERT INTO user_data.device_associations (
                tenant_id, association_id, member_id, device_id, role, effective_from
            ) VALUES
                ('{tenant_a}', gen_random_uuid(), '{member_a}', '{device_a}', 'primary_user', now() - interval '1 day'),
                ('{tenant_a}', gen_random_uuid(), '{member_b}', '{device_b_in_a}', 'primary_user', now() - interval '1 day'),
                ('{tenant_a}', gen_random_uuid(), '{member_b}', '{device_a}', 'shared_user', now() - interval '1 day'),
                ('{tenant_b}', gen_random_uuid(), '{member_b}', '{device_b}', 'primary_user', now() - interval '1 day');
            RESET ROLE;
            """,
            single_transaction=True,
        )

        if not dsn:
            pytest.skip("UAD_TEST_PG_DSN required for direct psycopg raw export & relay driver test")

        import psycopg  # noqa: PLC0415

        from services.api.auth.identity.models import InteractiveUserPrincipal  # noqa: E402
        from services.pg import (  # noqa: E402
            PgDurableQueue,
            PgObservationSink,
            PgProjectionWriter,
            PgTxManager,
            stable_observation_id,
        )
        from services.runtime.queue_relay import OutboxQueueRelay  # noqa: E402
        from services.runtime.raw_export import (  # noqa: E402
            SCOPE_ASSOCIATED_DEVICES,
            TARGET_RAW_OBSERVATIONS,
            AsyncRawExportService,
            RawExportError,
            RawExportRequest,
            RawExportWorker,
        )

        runner_dsn = _dsn_with_credentials(dsn, scratch_db, runner_role, runner_pw)
        tx = PgTxManager(runner_dsn)
        now_box = [datetime.now(timezone.utc)]
        clock = lambda: now_box[0]

        # 1. Ingest synthetic Tenant A & Tenant B envelopes via PgObservationSink
        sink_a = PgObservationSink(tx, tenant_id=tenant_a)
        sink_b = PgObservationSink(tx, tenant_id=tenant_b)

        idem_a = f"uad-idem-v1/{tenant_a}/{'a' * 64}"
        idem_b = f"uad-idem-v1/{tenant_b}/{'b' * 64}"
        env_a = stable_observation_id(idem_a)
        env_b = stable_observation_id(idem_b)
        sha_a = "a" * 64
        sha_b = "b" * 64

        envelope_a = {
            "source_id": source_id,
            "source_record_id": "live-raw-a-1",
            "observed_at": now_box[0].isoformat(),
            "ingested_at": now_box[0].isoformat(),
            "collector_version": "1.0.0",
            "schema_version": "1.0.0",
            "raw_value": {"label": "Example CPU A"},
        }
        envelope_b = {
            "source_id": source_id,
            "source_record_id": "live-raw-b-1",
            "observed_at": now_box[0].isoformat(),
            "ingested_at": now_box[0].isoformat(),
            "collector_version": "1.0.0",
            "schema_version": "1.0.0",
            "raw_value": {"label": "Example CPU B"},
        }

        sink_a.persist(
            [
                (
                    env_a,
                    tenant_a,
                    device_a,
                    "boinc",
                    idem_a,
                    sha_a,
                    "col-a-1",
                    "00000000-0000-4000-8000-000000000001",
                    json.dumps(envelope_a, sort_keys=True),
                    now_box[0].isoformat(),
                )
            ]
        )
        # A row ingested on device A before subject A became its primary user
        # (association starts now() - 1 day) belongs to an earlier user, even
        # though the device clock reports a time inside the window.
        idem_prev = f"uad-idem-v1/{tenant_a}/{'d' * 64}"
        env_prev = stable_observation_id(idem_prev)
        envelope_prev = {
            **envelope_a,
            "source_record_id": "live-raw-a-previous-owner",
            "observed_at": now_box[0].isoformat(),
            "ingested_at": (now_box[0] - timedelta(days=2)).isoformat(),
            "raw_value": {"label": "Example CPU of an earlier user"},
        }
        sink_a.persist(
            [
                (
                    env_prev,
                    tenant_a,
                    device_a,
                    "boinc",
                    idem_prev,
                    "d" * 64,
                    "col-a-prev",
                    "00000000-0000-4000-8000-000000000004",
                    json.dumps(envelope_prev, sort_keys=True),
                    now_box[0].isoformat(),
                )
            ]
        )
        sink_b.persist(
            [
                (
                    env_b,
                    tenant_b,
                    device_b,
                    "boinc",
                    idem_b,
                    sha_b,
                    "col-b-1",
                    "00000000-0000-4000-8000-000000000002",
                    json.dumps(envelope_b, sort_keys=True),
                    now_box[0].isoformat(),
                )
            ]
        )

        # A second subject inside Tenant A with its own device and raw rows.
        sink_a_peer = PgObservationSink(tx, tenant_id=tenant_a)
        idem_peer = f"uad-idem-v1/{tenant_a}/{'c' * 64}"
        env_peer = stable_observation_id(idem_peer)
        envelope_peer = {
            "source_id": source_id,
            "source_record_id": "live-raw-a-peer-1",
            "observed_at": now_box[0].isoformat(),
            "ingested_at": now_box[0].isoformat(),
            "collector_version": "1.0.0",
            "schema_version": "1.0.0",
            "raw_value": {"label": "Example CPU peer subject"},
        }
        sink_a_peer.persist(
            [
                (
                    env_peer,
                    tenant_a,
                    device_b_in_a,
                    "boinc",
                    idem_peer,
                    "c" * 64,
                    "col-a-peer-1",
                    "00000000-0000-4000-8000-000000000003",
                    json.dumps(envelope_peer, sort_keys=True),
                    now_box[0].isoformat(),
                )
            ]
        )

        # Peer subject's encrypted observation (no runtime sink writes this table).
        db.run(
            f"""
            SET LOCAL ROLE uad_migrator;
            INSERT INTO user_data.raw_observations (
                envelope_id, tenant_id, device_id, source_id, source_record_id,
                observed_at, ingested_at, collector_version, schema_version,
                content_type, payload_size, payload_sha256, cipher_suite, key_id,
                nonce, storage_backend, ciphertext
            ) VALUES (
                '{env_peer}', '{tenant_a}', '{device_b_in_a}', '{source_id}', 'live-raw-a-peer-obs-1',
                now(), now(), '1.0.0', '1.0.0', 'application/json', 42,
                repeat('d', 64), 'aes-256-gcm', 'kms://local-test/peer-key',
                '\\x010101010101010101010101'::bytea, 'postgres_inline', '\\x73796e746865746963'::bytea
            );
            RESET ROLE;
            """,
            single_transaction=True,
        )

        # 2. AsyncRawExportService under uad_raw_envelope_reader returns ONLY Tenant A rows
        principal_a = InteractiveUserPrincipal(
            principal_id=f"user:{subject_a}",
            subject_id=subject_a,
            tenant_id=tenant_a,
            session_id="sess-live-a",
            auth_method="oidc",
            scopes=frozenset({"tenant:read", "privacy:export"}),
            issuer="https://auth.uad.invalid",
            audience="uad-api",
            issued_at=now_box[0],
            expires_at=now_box[0] + timedelta(hours=1),
        )
        principal_b = InteractiveUserPrincipal(
            principal_id=f"user:{subject_b}",
            subject_id=subject_b,
            tenant_id=tenant_b,
            session_id="sess-live-b",
            auth_method="oidc",
            scopes=frozenset({"tenant:read", "privacy:export"}),
            issuer="https://auth.uad.invalid",
            audience="uad-api",
            issued_at=now_box[0],
            expires_at=now_box[0] + timedelta(hours=1),
        )

        export_svc = AsyncRawExportService(tx, clock=clock, subject_member_map=subject_member_map)
        export_worker = RawExportWorker(export_svc)
        res_a = export_worker.run_job(
            export_worker.submit_job(
                principal_a,
                RawExportRequest(tenant_id=tenant_a, subject_id=subject_a, limit=10, request_id=req_id),
            )
        )
        assert res_a.receipt.row_count == 1
        assert len(res_a.items) == 1
        assert res_a.items[0]["envelope_id"] == env_a
        assert res_a.items[0]["tenant_id"] == tenant_a
        assert res_a.receipt.receipt_digest.startswith("sha256:")
        assert res_a.receipt.applied_scope == SCOPE_ASSOCIATED_DEVICES
        assert res_a.receipt.scoped_device_ids == (device_a,)
        assert env_prev not in {row["envelope_id"] for row in res_a.items}

        # Subject scoping (#2458): subject A must not see the same-tenant raw rows
        # of the peer subject on device_b_in_a, for envelopes and observations.
        assert env_peer not in {row["envelope_id"] for row in res_a.items}
        peer_principal = InteractiveUserPrincipal(
            principal_id=f"user:{subject_b}",
            subject_id=subject_b,
            tenant_id=tenant_a,
            session_id="sess-live-a-peer",
            auth_method="oidc",
            scopes=frozenset({"tenant:read", "privacy:export"}),
            issuer="https://auth.uad.invalid",
            audience="uad-api",
            issued_at=now_box[0],
            expires_at=now_box[0] + timedelta(hours=1),
        )
        res_peer = _export(export_svc,
            peer_principal,
            RawExportRequest(tenant_id=tenant_a, subject_id=subject_b, limit=10, request_id=req_id),
        )
        # The peer's shared_user association on device A adds nothing.
        assert [row["envelope_id"] for row in res_peer.items] == [env_peer]
        assert res_peer.receipt.scoped_device_ids == (device_b_in_a,)
        with pytest.raises(RawExportError) as exc_shared:
            _export(export_svc,
                peer_principal,
                RawExportRequest(device_id=device_a, limit=10, request_id=req_id),
            )
        assert exc_shared.value.audit_reason == "device_not_associated_with_subject"
        res_a_obs = _export(export_svc,
            principal_a,
            RawExportRequest(
                tenant_id=tenant_a,
                subject_id=subject_a,
                target=TARGET_RAW_OBSERVATIONS,
                limit=10,
                request_id=req_id,
            ),
        )
        # The runtime sink does not write user_data.raw_observations, so the only
        # observation row is the peer's: subject A must get an empty page.
        assert res_a_obs.items == ()
        assert res_a_obs.receipt.scoped_device_ids == (device_a,)

        # Subject A cannot request the peer subject's device, even inside its tenant.
        with pytest.raises(RawExportError) as exc_device:
            _export(export_svc,
                principal_a,
                RawExportRequest(device_id=device_b_in_a, limit=10, request_id=req_id),
            )
        assert exc_device.value.error_code == "UAD_AUTH_FORBIDDEN"
        assert exc_device.value.audit_reason == "device_not_associated_with_subject"

        # A subject with no device mapping fails closed instead of scanning the tenant.
        unbound_principal = InteractiveUserPrincipal(
            principal_id="user:synthetic-subject-delta-01",
            subject_id="synthetic-subject-delta-01",
            tenant_id=tenant_a,
            session_id="sess-live-unbound",
            auth_method="oidc",
            scopes=frozenset({"tenant:read", "privacy:export"}),
            issuer="https://auth.uad.invalid",
            audience="uad-api",
            issued_at=now_box[0],
            expires_at=now_box[0] + timedelta(hours=1),
        )
        with pytest.raises(RawExportError) as exc_unbound:
            _export(export_svc,
                unbound_principal,
                RawExportRequest(tenant_id=tenant_a, limit=10, request_id=req_id),
            )
        assert exc_unbound.value.error_code == "UAD_AUTH_FORBIDDEN"
        # No subject -> member binding, so the export never reaches a raw read.
        assert exc_unbound.value.audit_reason == "subject_not_bound_to_member"

        # A bound member with no active association also fails closed.
        orphan_svc = AsyncRawExportService(
            tx,
            clock=clock,
            subject_member_map={**subject_member_map, "synthetic-subject-delta-01": member_b_in_a},
        )
        with pytest.raises(RawExportError) as exc_orphan:
            _export(orphan_svc,
                unbound_principal,
                RawExportRequest(tenant_id=tenant_a, limit=10, request_id=req_id),
            )
        assert exc_orphan.value.audit_reason == "no_subject_device_association"

        # Cross-tenant export request refused fail-closed
        with pytest.raises(RawExportError) as exc_cross:
            export_worker.submit_job(
                principal_b,
                RawExportRequest(tenant_id=tenant_a, subject_id=subject_b, limit=10, request_id=req_id),
            )
        assert exc_cross.value.error_code == "UAD_AUTH_TENANT_MISMATCH"

        # 3. Empty uad.tenant_id under uad_raw_envelope_reader returns 0 rows (forced RLS)
        with psycopg.connect(runner_dsn) as raw_conn:
            with raw_conn.transaction():
                with raw_conn.cursor() as cur:
                    cur.execute("SET LOCAL ROLE uad_raw_envelope_reader")
                    cur.execute("SELECT set_config('uad.tenant_id', '', true)")
                    cur.execute("SELECT count(*) FROM user_data.raw_envelopes")
                    assert cur.fetchone()[0] == 0

        # 4. uad_tenant_reader hits InsufficientPrivilege on user_data.raw_envelopes
        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            with psycopg.connect(runner_dsn) as raw_conn:
                with raw_conn.transaction():
                    with raw_conn.cursor() as cur:
                        cur.execute("SET LOCAL ROLE uad_tenant_reader")
                        cur.execute("SELECT set_config('uad.tenant_id', %s, true)", (tenant_a,))
                        cur.execute("SELECT count(*) FROM user_data.raw_envelopes")

        # 5. OutboxQueueRelay end-to-end: lease -> process -> ack for Tenant A, then dead-letter for Tenant B
        queue = PgDurableQueue(tx, clock=clock, max_attempts=2, backoff_base=1.0, backoff_cap=4.0)
        writer = PgProjectionWriter(tx)

        def project_or_fail(msg, active_conn) -> None:
            if msg.tenant_id == tenant_b:
                raise RuntimeError(f"synthetic failure for {tenant_b}")
            writer.write_observation(
                msg.tenant_id,
                {
                    "observation_id": "99999999-9999-4999-8999-999999999991",
                    "device_id": msg.device_id,
                    "envelope_id": msg.envelope_id,
                    "source_id": source_id,
                    "source_record_id": "live-raw-a-1",
                    "observed_at": now_box[0],
                    "ingested_at": now_box[0],
                    "collector_version": "1.0.0",
                    "schema_version": "1.0.0",
                    "normalized_value": {"field_name": "cpu_model", "value": "Example CPU A"},
                    "quality_state": "observed",
                },
                conn=active_conn,
            )

        relay = OutboxQueueRelay(queue, project_or_fail, clock=clock)

        # Attempt 1 on Tenant A -> acked & processed
        out_a = relay.process_one([tenant_a])
        assert out_a is not None and out_a["status"] == "acked" and out_a["applied"] is True
        # Three Tenant A envelopes (subject A, the earlier user's row and the peer
        # subject) were ingested.
        assert queue.counts(tenant_id=tenant_a) == {"ready": 2, "leased": 0, "done": 1, "dead": 0, "receipts": 3}

        # Attempt 1 on Tenant B -> retried with backoff
        out_b1 = relay.process_one([tenant_b])
        assert out_b1 is not None and out_b1["status"] == "retried" and out_b1["dead_lettered"] is False
        assert relay.process_one([tenant_b]) is None  # hidden by backoff

        # Advance clock past backoff -> Attempt 2 dead-letters Tenant B message
        now_box[0] = now_box[0] + timedelta(seconds=5)
        out_b2 = relay.process_one([tenant_b])
        assert out_b2 is not None and out_b2["status"] == "dead_lettered" and out_b2["dead_lettered"] is True
        assert queue.counts(tenant_id=tenant_b) == {"ready": 0, "leased": 0, "done": 0, "dead": 1, "receipts": 1}

        # Low-cardinality metrics never leak tenant_id or device_id
        snap = json.dumps(relay.metrics.snapshot())
        assert "tenant_id" not in snap and "device_id" not in snap
        assert relay.metrics.validate() == []

        # 6. PgDurableQueue.quarantine moves an active lease directly to dead_letters on attempt 1
        sink_a.persist(
            [
                (
                    env_a.replace("0", "1", 1) if not env_a.startswith("1") else "11111111-0000-4000-8000-000000000099",
                    tenant_a,
                    device_a,
                    "boinc",
                    f"uad-idem-v1/{tenant_a}/{'f' * 64}",
                    "f" * 64,
                    "col-a-1",
                    "00000000-0000-4000-8000-000000000001",
                    json.dumps(envelope_a, sort_keys=True),
                    now_box[0].isoformat(),
                )
            ]
        )
        # Tenant A still has the earlier user's queued message; it becomes the
        # message quarantined below.
        poison_queue = PgDurableQueue(tx, clock=clock, max_attempts=5, backoff_base=1.0, backoff_cap=4.0)
        poison_lease = poison_queue.lease_fair("live-worker-quarantine", [tenant_a])
        assert poison_lease is not None
        assert poison_queue.quarantine(poison_lease, "non_observation_kind") is True
        # The peer subject's message and the new one are still queued.
        assert poison_queue.counts(tenant_id=tenant_a) == {"ready": 2, "leased": 0, "done": 1, "dead": 1, "receipts": 4}
    finally:
        root_db.run(f"DROP DATABASE IF EXISTS {scratch_db} WITH (FORCE);")
        root_db.run(f"DROP ROLE IF EXISTS {runner_role};")
