"""Live PostgreSQL 16 end-to-end integration test for PgBackedRuntimeBackend.

Skips cleanly when UAD_TEST_PG_DSN and UAD_TEST_PG_CONTAINER are unset;
executed by ``pytest -q database/`` in CI (postgres-verify.yml).
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import secrets
import sys
from urllib.parse import urlsplit, urlunsplit
import uuid

import pytest

CONSOLIDATED_DIR = Path(__file__).resolve().parent
ROOT = CONSOLIDATED_DIR.parents[2]
_SHELL_DIR = ROOT / "apps" / "dashboard" / "architecture" / "shell"
for _candidate in (str(ROOT), str(ROOT / "packages"), str(_SHELL_DIR)):
    if _candidate not in sys.path:
        sys.path.insert(0, _candidate)

VERIFIER_PATH = CONSOLIDATED_DIR / "verify_consolidated.py"


def _load_verifier():
    name = "verify_consolidated_pg_http_bff_live"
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
def test_pg_http_bff_end_to_end_live_postgres_16() -> None:
    """Exercise PgBackedRuntimeBackend -> ApiRuntimeApp -> IngestWorkerLoop -> DashboardBffApp against live PG 16."""
    v = _load_verifier()
    dsn = os.environ.get("UAD_TEST_PG_DSN")
    container = os.environ.get("UAD_TEST_PG_CONTAINER")
    pg_user = os.environ.get("UAD_TEST_PG_USER", "postgres")
    root_db = v.PsqlRunner(container=container, dsn=dsn, user=pg_user)

    suffix = secrets.token_hex(6)
    scratch_db = f"uad_pg_bff_live_{suffix}"
    runner_role = f"uad_bff_runner_{suffix}"
    runner_pw = "uad-dev-throwaway"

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
            GRANT uad_migrator, uad_ingest_writer, uad_tenant_reader, uad_catalog_reader,
                  uad_raw_envelope_reader, uad_hw_catalog_writer, uad_sw_catalog_writer,
                  uad_raw_writer, uad_raw_reader, uad_raw_redactor, uad_retention_worker
               TO {runner_role};
            """,
            single_transaction=True,
        )

        if not dsn:
            pytest.skip("UAD_TEST_PG_DSN required for direct psycopg PgBackedRuntimeBackend test")

        import psycopg  # noqa: PLC0415

        from apps.dashboard_bff.server import DashboardBffApp  # noqa: E402
        from services.api.limits.budgets.limits_budgets import BudgetLimiter  # noqa: E402
        from services.pg import PgRole, PgTxManager  # noqa: E402
        from services.runtime.oidc_jwks import (  # noqa: E402
            JwkKeyring,
            JwkRecord,
            OidcJwtVerifier,
            OidcStubProvider,
            generate_es256_keypair,
            generate_rs256_keypair,
        )
        from services.runtime.pg_backend import (  # noqa: E402
            DEFAULT_DEVICE_A,
            DEFAULT_SOURCE_A,
            DEFAULT_TENANT_A,
            DEFAULT_TENANT_B,
            PgBackedRuntimeBackend,
            _default_oidc_clients,
            bootstrap_live_lab_database,
        )

        runner_dsn = _dsn_with_credentials(dsn, scratch_db, runner_role, runner_pw)
        seed_res = bootstrap_live_lab_database(runner_dsn)
        assert seed_res["hw_inserted"] == 2
        assert seed_res["sw_inserted"] == 1

        now = datetime.now(timezone.utc)
        es_priv, es_pub = generate_es256_keypair("live-es256")
        rs_priv, rs_pub = generate_rs256_keypair("live-rs256", use_cache=True)
        keyring = JwkKeyring(
            [
                JwkRecord("live-es256", "ES256", es_pub, now - timedelta(hours=1), now + timedelta(days=1), private_key=es_priv),
                JwkRecord("live-rs256", "RS256", rs_pub, now - timedelta(hours=1), now + timedelta(days=1), private_key=rs_priv),
            ]
        )
        issuer = "http://oidc-stub:8090"
        audience = "uad-api"
        provider = OidcStubProvider(
            issuer=issuer,
            audience=audience,
            keyring=keyring,
            clock=lambda: now,
            clients=_default_oidc_clients(),
        )

        tx_manager = PgTxManager(runner_dsn)
        backend = PgBackedRuntimeBackend(tx_manager, clock=lambda: now)
        verifier = OidcJwtVerifier(
            expected_issuer=issuer,
            expected_audience=audience,
            keyring=keyring,
            identity_store=backend.credential_store,
        )
        api_app = backend.build_api_app(verifier=verifier, budget_limiter=BudgetLimiter(), clock=lambda: now)
        worker = backend.build_worker(clock=lambda: now)
        bff_app = DashboardBffApp(
            default_tenant_id=DEFAULT_TENANT_A,
            authorized_tenants={DEFAULT_TENANT_A},
            auto_provision_session=True,
            hardware_catalog_store=backend.hardware_catalog_store,  # type: ignore[arg-type]
            software_catalog_store=backend.software_catalog_store,  # type: ignore[arg-type]
            readiness_check=backend.check_ready,
            clock=lambda: now,
        )

        def _mint(client_id: str) -> str:
            st, _, raw = provider.dispatch(
                "POST",
                "/oauth/token",
                headers={"Content-Type": "application/json"},
                body=json.dumps({"grant_type": "client_credentials", "client_id": client_id}).encode("utf-8"),
            )
            assert st == 200
            return json.loads(raw.decode("utf-8"))["access_token"]

        col_token = _mint("collector-a")
        user_a_token = _mint("user-a")
        user_b_token = _mint("user-b")
        revoked_token = _mint("collector-revoked")
        req_id = "req-live-pg-http-bff-01"

        # 1. ObservationsEndpoint -> PgObservationSink
        rec_id = f"live-pg-e2e-{suffix}"
        digest = hashlib.sha256(f"{DEFAULT_SOURCE_A}\x1f{rec_id}".encode("utf-8")).hexdigest()
        now_iso = now.strftime("%Y-%m-%dT%H:%M:%SZ")
        envelope = {
            "tenant_id": DEFAULT_TENANT_A,
            "device_id": DEFAULT_DEVICE_A,
            "observation_id": str(uuid.uuid4()),
            "idempotency_key": f"uad-idem-v1/{DEFAULT_TENANT_A}/{digest}",
            "source_id": DEFAULT_SOURCE_A,
            "source_record_id": rec_id,
            "observed_at": now_iso,
            "ingested_at": now_iso,
            "clock": {"origin": "collector", "quality": "synchronized", "skew_ms": 0},
            "collector_version": "1.0.0",
            "schema_version": "2.0.0",
            "consent": {"purpose": "passive_discovery", "consent_event_id": "44444444-4444-4444-8444-444444444444"},
            "payload_schema": {"id": "uad.payload.boinc.host", "version": "1.0.0"},
            "raw_value": {"field_name": "cpu_model", "label": "AlphaSynthCPU 1000", "ncpus": 8},
            "normalized_value": {"field_name": "cpu_model", "value": "AlphaSynthCPU 1000"},
            "catalog_id": None,
            "match_confidence": None,
        }
        ing_resp = api_app.dispatch(
            "POST",
            "/v1/observations:batch",
            headers={
                "Authorization": f"Bearer {col_token}",
                "Content-Type": "application/json",
                "X-Request-Id": req_id,
                "X-Tenant-Id": DEFAULT_TENANT_A,
            },
            body=json.dumps({"batch_version": "1.0.0", "batch_id": str(uuid.uuid4()), "observations": [envelope]}).encode("utf-8"),
        )
        assert ing_resp.status == 202
        assert ing_resp.json()["receipt"]["counts"]["accepted"] == 1

        # 2. IngestWorkerLoop -> PgProjectionWriter
        outcomes = worker.drain([DEFAULT_TENANT_B, DEFAULT_TENANT_A])
        assert len(outcomes) == 1
        assert outcomes[0]["status"] == "acked"

        # 3. ApiRuntimeApp.dispatch -> PgTenantReadRepo
        obs_resp = api_app.dispatch(
            "GET",
            f"/api/v1/tenants/{DEFAULT_TENANT_A}/observations",
            headers={
                "Authorization": f"Bearer {user_a_token}",
                "X-Request-Id": req_id,
                "X-Tenant-Id": DEFAULT_TENANT_A,
            },
        )
        assert obs_resp.status == 200
        items = obs_resp.json()["items"]
        assert len(items) == 1
        assert items[0]["source_record_id"] == rec_id

        # 4. Cross-tenant RLS isolation (API + direct PG RLS check)
        cross_api = api_app.dispatch(
            "GET",
            f"/api/v1/tenants/{DEFAULT_TENANT_A}/observations",
            headers={
                "Authorization": f"Bearer {user_b_token}",
                "X-Request-Id": req_id,
                "X-Tenant-Id": DEFAULT_TENANT_B,
            },
        )
        assert cross_api.status == 403
        b_obs = api_app.dispatch(
            "GET",
            f"/api/v1/tenants/{DEFAULT_TENANT_B}/observations",
            headers={
                "Authorization": f"Bearer {user_b_token}",
                "X-Request-Id": req_id,
                "X-Tenant-Id": DEFAULT_TENANT_B,
            },
        )
        assert b_obs.status == 200
        assert b_obs.json()["items"] == []

        with psycopg.connect(runner_dsn) as raw_conn:
            with raw_conn.transaction():
                with raw_conn.cursor() as cur:
                    cur.execute("SET LOCAL ROLE uad_tenant_reader")
                    cur.execute("SELECT set_config('uad.tenant_id', %s, true)", (DEFAULT_TENANT_B,))
                    cur.execute("SELECT count(*) FROM user_data.observations")
                    assert cur.fetchone()[0] == 0
                    cur.execute("SELECT set_config('uad.tenant_id', '', true)")
                    cur.execute("SELECT count(*) FROM user_data.observations")
                    assert cur.fetchone()[0] == 0

        # 5. Revoked collector credential fails closed (401)
        rev_resp = api_app.dispatch(
            "POST",
            "/v1/observations:batch",
            headers={
                "Authorization": f"Bearer {revoked_token}",
                "Content-Type": "application/json",
                "X-Request-Id": req_id,
                "X-Tenant-Id": DEFAULT_TENANT_A,
            },
            body=b"{}",
        )
        assert rev_resp.status == 401

        # 6. Catalog API + Dashboard BFF SSR checks
        hw_resp = api_app.dispatch(
            "GET",
            "/api/v1/hardware/catalog/products",
            headers={"Authorization": f"Bearer {user_a_token}", "X-Request-Id": req_id},
        )
        assert hw_resp.status == 200
        assert any(it["title"] == "AlphaSynthCPU 1000" for it in hw_resp.json()["items"])

        inv_resp = bff_app.dispatch("GET", "/inventory")
        assert inv_resp.status == 200
        assert DEFAULT_TENANT_A not in inv_resp.text()
        cookie = inv_resp.headers["Set-Cookie"].split(";", 1)[0]
        hw_ssr = bff_app.dispatch("GET", "/catalog/hardware", headers={"Cookie": cookie})
        assert hw_ssr.status == 200
        assert "AlphaSynthCPU 1000" in hw_ssr.text()

        # Verify PgRole.UAD_CATALOG_READER cannot touch user_data
        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            with tx_manager.transaction(PgRole.UAD_CATALOG_READER) as cat_conn:
                with cat_conn.cursor() as cur:
                    cur.execute("SELECT count(*) FROM user_data.observations")
    finally:
        root_db.run(f"DROP DATABASE IF EXISTS {scratch_db} WITH (FORCE);")
        root_db.run(f"DROP ROLE IF EXISTS {runner_role};")
