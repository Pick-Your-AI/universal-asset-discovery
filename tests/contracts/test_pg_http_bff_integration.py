"""Offline integration tests for PgBackedRuntimeBackend -> ApiRuntimeApp -> DashboardBffApp.

Uses an in-memory mocked psycopg connection (no live PostgreSQL or Docker required)
to exercise the real SQL repository classes (``PgObservationSink``, ``PgDurableQueue``,
``PgProjectionWriter``, ``PgTenantReadRepo``, ``PgCatalogReadRepo``,
``PgCollectorCredentialStore``) wired through ``PgBackedRuntimeBackend`` to
``ApiRuntimeApp.dispatch`` and ``DashboardBffApp.dispatch``, plus workflow and
Compose artifact checks.
"""

from __future__ import annotations

import ast
import copy
from datetime import datetime, timedelta, timezone
import hashlib
import json
from pathlib import Path
import re
import sys
from typing import Any
import uuid

import pytest

ROOT = Path(__file__).resolve().parents[2]
_SHELL_DIR = ROOT / "apps" / "dashboard" / "architecture" / "shell"
for _candidate in (str(ROOT), str(ROOT / "packages"), str(_SHELL_DIR)):
    if _candidate not in sys.path:
        sys.path.insert(0, _candidate)

from apps.dashboard_bff.server import DashboardBffApp  # noqa: E402
from services.api.architecture.contracts import (  # noqa: E402
    PROBLEM_MEDIA_TYPE,
    validate_problem_document,
)
from services.api.limits.budgets.limits_budgets import BudgetLimiter  # noqa: E402
from services.pg.connection import PgTxManager  # noqa: E402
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
    DEFAULT_DEVICE_B,
    DEFAULT_ENROLLMENT_A,
    DEFAULT_ENROLLMENT_REVOKED,
    DEFAULT_SOURCE_A,
    DEFAULT_TENANT_A,
    DEFAULT_TENANT_B,
    DEFAULT_USER_A_UUID,
    DEFAULT_USER_B_UUID,
    PgBackedRuntimeBackend,
    _default_oidc_clients,
)

NOW = datetime(2026, 6, 1, 12, 0, 0, tzinfo=timezone.utc)
ISSUER = "http://oidc-stub:8090"
AUDIENCE = "uad-api"
REQ_ID = "req-pg-http-bff-0001"


# ---------------------------------------------------------------------------
# Mocked psycopg Connection/Cursor enforcing role + uad.tenant_id RLS
# ---------------------------------------------------------------------------


class _ColDesc:
    def __init__(self, name: str) -> None:
        self.name = name


class _MockTxContext:
    def __init__(self, conn: _MockPgConnection) -> None:
        self.conn = conn

    def __enter__(self) -> _MockTxContext:
        self.conn.role = "postgres"
        self.conn.tenant_guc = ""
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.conn.role = "postgres"
        self.conn.tenant_guc = ""


class _MockPgCursor:
    def __init__(self, conn: _MockPgConnection) -> None:
        self.conn = conn
        self.description: list[_ColDesc] | None = None
        self._rows: list[tuple[Any, ...]] = []
        self.rowcount: int = 0

    def __enter__(self) -> _MockPgCursor:
        return self

    def __exit__(self, *args: object) -> None:
        return None

    def fetchall(self) -> list[tuple[Any, ...]]:
        return list(self._rows)

    def fetchone(self) -> tuple[Any, ...] | None:
        return self._rows[0] if self._rows else None

    def _set_result(self, cols: list[str], rows: list[tuple[Any, ...]]) -> None:
        self.description = [_ColDesc(c) for c in cols]
        self._rows = rows
        self.rowcount = len(rows)

    def execute(self, sql: str, params: Any = None) -> None:
        norm = " ".join(sql.strip().split())
        low = norm.lower()
        p = tuple(params) if isinstance(params, (list, tuple)) else (() if params is None else (params,))
        self.description = None
        self._rows = []
        self.rowcount = 0

        if low.startswith("set local role "):
            self.conn.role = norm.split()[-1]
            return
        if low == "reset role":
            self.conn.role = "postgres"
            return
        if low.startswith("select set_config('uad.tenant_id'"):
            self.conn.tenant_guc = str(p[0] or "")
            self._set_result(["set_config"], [(self.conn.tenant_guc,)])
            return

        db = self.conn.db
        tid_guc = self.conn.tenant_guc

        # user_data.collector_credentials JOIN user_data.enrollments
        if "from user_data.collector_credentials" in low:
            req_tid, cred_id = str(p[0]), str(p[1])
            if tid_guc != req_tid:
                self._set_result(
                    ["credential_id", "tenant_id", "device_id", "scopes", "not_before", "expires_at", "retire_at", "revoked_at", "enrollment_status", "collector_type"],
                    [],
                )
                return
            rows = []
            for c in db["collector_credentials"]:
                if c["tenant_id"] == tid_guc and c["credential_id"] == cred_id:
                    enr = next(
                        (e for e in db["enrollments"] if e["tenant_id"] == tid_guc and e["enrollment_id"] == c["enrollment_id"]),
                        None,
                    )
                    if enr is not None:
                        rows.append(
                            (
                                c["credential_id"],
                                c["tenant_id"],
                                enr["redeemed_device_id"] or enr["device_id"],
                                c["scopes"],
                                c["not_before"],
                                c["expires_at"],
                                c.get("retire_at"),
                                c.get("revoked_at"),
                                enr["status"],
                                enr["collector_type"],
                            )
                        )
            cols = (
                ["credential_id", "tenant_id", "device_id", "scopes", "not_before", "expires_at", "retire_at", "revoked_at", "enrollment_status", "collector_type"]
                if "retire_at" in low
                else ["credential_id", "tenant_id", "device_id", "collector_type", "enrollment_status", "expires_at", "revoked_at"]
            )
            if "retire_at" not in low:
                rows = [(r[0], r[1], r[2], r[9], r[8], r[5], r[7]) for r in rows]
            self._set_result(cols, rows)
            return

        # user_data.tenant_members
        if "from user_data.tenant_members" in low:
            req_tid = str(p[0])
            if tid_guc != req_tid:
                self._set_result(["tenant_id", "member_id", "role", "effective_from", "effective_to"], [])
                return
            rows = []
            for m in db["tenant_members"]:
                if m["tenant_id"] == tid_guc:
                    if "member_id = %s::uuid" in low and m["member_id"] != str(p[1]):
                        continue
                    rows.append((m["tenant_id"], m["member_id"], m["role"], m["effective_from"], m["effective_to"]))
            self._set_result(["tenant_id", "member_id", "role", "effective_from", "effective_to"], rows)
            return

        # user_data.raw_receipts
        if "from user_data.raw_receipts" in low:
            req_tid = str(p[0])
            if tid_guc != req_tid:
                self._set_result(["envelope_id", "raw_sha256"], [])
                return
            if "count(*)" in low:
                cnt = sum(1 for r in db["raw_receipts"] if r["tenant_id"] == tid_guc)
                self._set_result(["count"], [(cnt,)])
                return
            eids = set(str(x) for x in p[1])
            rows = [
                (r["envelope_id"], r["raw_sha256"])
                for r in db["raw_receipts"]
                if r["tenant_id"] == tid_guc and r["envelope_id"] in eids
            ]
            self._set_result(["envelope_id", "raw_sha256"], rows)
            return

        # INSERT devices / raw_envelopes / raw_receipts / outbox / processed / observations / history
        if low.startswith("insert into user_data.devices"):
            did, tid = str(p[0]), str(p[1])
            if tid == tid_guc and not any(d["device_id"] == did and d["tenant_id"] == tid for d in db["devices"]):
                db["devices"].append({"device_id": did, "tenant_id": tid, "created_at": NOW})
                self.rowcount = 1
            return
        if low.startswith("insert into user_data.raw_envelopes"):
            eid, tid = str(p[0]), str(p[1])
            if tid == tid_guc and not any(e["envelope_id"] == eid for e in db["raw_envelopes"]):
                db["raw_envelopes"].append(
                    {
                        "envelope_id": eid,
                        "tenant_id": tid,
                        "device_id": str(p[2]),
                        "source_id": str(p[3]),
                        "source_record_id": str(p[4]),
                        "observed_at": p[5],
                        "ingested_at": p[6],
                        "collector_version": str(p[7]),
                        "schema_version": str(p[8]),
                        "raw_value": json.loads(p[9]) if isinstance(p[9], str) else p[9],
                        "payload_sha256": str(p[10]),
                    }
                )
                self.rowcount = 1
            return
        if low.startswith("insert into user_data.raw_receipts"):
            tid, eid = str(p[0]), str(p[1])
            if tid == tid_guc:
                db["raw_receipts"].append(
                    {
                        "tenant_id": tid,
                        "envelope_id": eid,
                        "device_id": str(p[2]),
                        "source_namespace": str(p[3]),
                        "raw_sha256": str(p[4]),
                        "received_at": p[5],
                    }
                )
                self.rowcount = 1
            return
        if low.startswith("insert into user_data.outbox"):
            tid, eid = str(p[0]), str(p[1])
            db["seq"] += 1
            msg_id = db["seq"]
            db["outbox"].append(
                {
                    "message_id": msg_id,
                    "tenant_id": tid,
                    "envelope_id": eid,
                    "kind": "observation",
                    "device_id": str(p[2]),
                    "source_namespace": str(p[3]),
                    "state": "ready",
                    "attempts": 0,
                    "visible_at": p[4],
                    "lease_owner": None,
                    "lease_token": None,
                    "lease_expires_at": None,
                }
            )
            self._set_result(["message_id"], [(msg_id,)])
            return
        if "from user_data.outbox as o" in low:
            req_tid = str(p[0])
            if tid_guc != req_tid:
                self._set_result(["message_id", "kind", "attempts"], [])
                return
            ready = [m for m in db["outbox"] if m["tenant_id"] == tid_guc and m["state"] == "ready"]
            if not ready:
                self._set_result(["message_id", "kind", "attempts"], [])
                return
            m = sorted(ready, key=lambda x: x["message_id"])[0]
            self._set_result(["message_id", "kind", "attempts"], [(m["message_id"], m["kind"], m["attempts"])])
            return
        if low.startswith("update user_data.outbox set state = 'leased'"):
            worker_id, token, expires, req_tid, msg_id = str(p[0]), str(p[1]), p[2], str(p[3]), int(p[4])
            for m in db["outbox"]:
                if m["tenant_id"] == tid_guc == req_tid and m["message_id"] == msg_id:
                    m["state"] = "leased"
                    m["attempts"] += 1
                    m["lease_owner"] = worker_id
                    m["lease_token"] = token
                    m["lease_expires_at"] = expires
                    self._set_result(
                        ["envelope_id", "tenant_id", "device_id", "source_namespace", "attempts"],
                        [(m["envelope_id"], m["tenant_id"], m["device_id"], m["source_namespace"], m["attempts"])],
                    )
                    return
            return
        if low.startswith("insert into user_data.tenant_service"):
            return
        if "from user_data.raw_envelopes" in low:
            req_tid, eid = str(p[0]), str(p[1])
            rows = [
                (
                    e["envelope_id"],
                    e["tenant_id"],
                    e["device_id"],
                    e["source_id"],
                    e["source_record_id"],
                    e["observed_at"],
                    e["ingested_at"],
                    e["collector_version"],
                    e["schema_version"],
                    e["raw_value"],
                    e["payload_sha256"],
                )
                for e in db["raw_envelopes"]
                if e["tenant_id"] == tid_guc == req_tid and e["envelope_id"] == eid
            ]
            self._set_result(
                ["envelope_id", "tenant_id", "device_id", "source_id", "source_record_id", "observed_at", "ingested_at", "collector_version", "schema_version", "raw_value", "payload_sha256"],
                rows,
            )
            return
        if low.startswith("insert into user_data.processed"):
            key = (str(p[0]), str(p[1]), str(p[2]))
            if key not in db["processed"]:
                db["processed"].add(key)
                self.rowcount = 1
            else:
                self.rowcount = 0
            return
        if low.startswith("insert into user_data.observations"):
            obs_id, tid = str(p[0]), str(p[1])
            if tid == tid_guc and not any(o["observation_id"] == obs_id for o in db["observations"]):
                db["observations"].append(
                    {
                        "observation_id": obs_id,
                        "tenant_id": tid,
                        "device_id": str(p[2]),
                        "envelope_id": str(p[3]),
                        "source_id": str(p[4]),
                        "source_record_id": str(p[5]),
                        "observed_at": p[6],
                        "ingested_at": p[7],
                        "collector_version": str(p[8]),
                        "schema_version": str(p[9]),
                        "normalized_value": json.loads(p[10]) if isinstance(p[10], str) else p[10],
                        "catalog_id": p[11],
                        "match_confidence": p[12],
                        "quality_state": p[13],
                        "quality_reasons": p[14],
                        "catalog_subject_id": p[15],
                        "catalog_kind": p[16],
                    }
                )
                self.rowcount = 1
            return
        if low.startswith("insert into user_data.observation_history"):
            self.rowcount = 1
            return
        if low.startswith("update user_data.outbox set state = 'done'"):
            req_tid, msg_id, tok = str(p[0]), int(p[1]), str(p[2])
            for m in db["outbox"]:
                if m["tenant_id"] == tid_guc == req_tid and m["message_id"] == msg_id and m["lease_token"] == tok:
                    m["state"] = "done"
                    m["lease_token"] = None
                    self.rowcount = 1
                    return
            return

        # Tenant reads
        if "from user_data.devices" in low:
            req_tid = str(p[0])
            if tid_guc != req_tid:
                self._set_result(["device_id", "tenant_id", "created_at"], [])
                return
            rows = [(d["device_id"], d["tenant_id"], d["created_at"]) for d in db["devices"] if d["tenant_id"] == tid_guc]
            self._set_result(["device_id", "tenant_id", "created_at"], rows)
            return
        if "from user_data.observations" in low:
            req_tid = str(p[0])
            cols = [
                "observation_id", "tenant_id", "device_id", "envelope_id", "source_id",
                "source_record_id", "observed_at", "ingested_at", "collector_version",
                "schema_version", "normalized_value", "catalog_id", "match_confidence",
                "quality_state", "quality_reasons", "catalog_subject_id", "catalog_kind",
            ]
            if tid_guc != req_tid:
                self._set_result(cols, [])
                return
            rows = [
                tuple(o[c] for c in cols)
                for o in db["observations"]
                if o["tenant_id"] == tid_guc
            ]
            self._set_result(cols, rows)
            return

        # Shared catalog reads (uad_catalog_reader)
        if "from hardware_catalog.products" in low:
            cols = ["product_id", "vendor_id", "vendor_name", "category", "title", "evidence"]
            rows = []
            for prod in db["hw_products"]:
                if "p.vendor_id = %s" in low and prod["vendor_id"] != str(p[0]):
                    continue
                if "p.product_id = %s" in low and prod["product_id"] != str(p[0]):
                    continue
                rows.append((prod["product_id"], prod["vendor_id"], prod["vendor_name"], prod["category"], prod["title"], prod["evidence"]))
            self._set_result(cols, rows)
            return
        if "from hardware_catalog.revisions" in low:
            cols = ["revision_id", "product_id", "revision_label", "revision_status", "evidence"]
            rows = [
                (r["revision_id"], r["product_id"], r["revision_label"], r["revision_status"], r["evidence"])
                for r in db["hw_revisions"]
                if r["product_id"] == str(p[0])
            ]
            self._set_result(cols, rows)
            return
        if "from software_catalog.software_products" in low:
            cols = ["product_id", "publisher", "product_name", "family", "lifecycle_state", "verification_state", "source_id", "source_record_id", "created_at"]
            rows = [tuple(sp[c] for c in cols) for sp in db["sw_products"]]
            self._set_result(cols, rows)
            return
        if "from software_catalog.software_release_versions" in low:
            cols = ["release_id", "product_id", "edition_id", "edition_name", "version", "version_scheme", "build", "release_date", "lifecycle_state", "verification_state", "source_id", "source_record_id", "created_at"]
            rows = [tuple(sr[c] for c in cols) for sr in db["sw_releases"] if sr["product_id"] == str(p[0])]
            self._set_result(cols, rows)
            return


class _MockPgConnection:
    def __init__(self) -> None:
        self.role = "postgres"
        self.tenant_guc = ""
        self.db: dict[str, Any] = {
            "seq": 0,
            "devices": [{"device_id": DEFAULT_DEVICE_A, "tenant_id": DEFAULT_TENANT_A, "created_at": NOW}],
            "raw_envelopes": [],
            "raw_receipts": [],
            "outbox": [],
            "processed": set(),
            "observations": [],
            "tenant_members": [
                {"tenant_id": DEFAULT_TENANT_A, "member_id": DEFAULT_USER_A_UUID, "role": "admin", "effective_from": NOW - timedelta(days=1), "effective_to": None},
                {"tenant_id": DEFAULT_TENANT_B, "member_id": DEFAULT_USER_B_UUID, "role": "admin", "effective_from": NOW - timedelta(days=1), "effective_to": None},
            ],
            "enrollments": [
                {"tenant_id": DEFAULT_TENANT_A, "enrollment_id": DEFAULT_ENROLLMENT_A, "device_id": DEFAULT_DEVICE_A, "redeemed_device_id": DEFAULT_DEVICE_A, "collector_type": "boinc", "status": "redeemed", "expires_at": NOW + timedelta(days=30)},
                {"tenant_id": DEFAULT_TENANT_A, "enrollment_id": DEFAULT_ENROLLMENT_REVOKED, "device_id": DEFAULT_DEVICE_A, "redeemed_device_id": None, "collector_type": "boinc", "status": "revoked", "expires_at": NOW + timedelta(days=30)},
            ],
            "collector_credentials": [
                {"tenant_id": DEFAULT_TENANT_A, "credential_id": "cred-col-a", "enrollment_id": DEFAULT_ENROLLMENT_A, "scopes": ["ingest:write"], "not_before": NOW - timedelta(hours=1), "expires_at": NOW + timedelta(days=30), "revoked_at": None},
                {"tenant_id": DEFAULT_TENANT_A, "credential_id": "cred-col-revoked", "enrollment_id": DEFAULT_ENROLLMENT_REVOKED, "scopes": ["ingest:write"], "not_before": NOW - timedelta(hours=2), "expires_at": NOW + timedelta(days=30), "revoked_at": NOW - timedelta(minutes=30)},
            ],
            "hw_products": [
                {
                    "product_id": "uad-hw-prod:alphasynthsilicon-alphasynthcpu-1000",
                    "vendor_id": "uad-hw-ven:alphasynthsilicon",
                    "vendor_name": "AlphaSynthSilicon",
                    "category": "cpu",
                    "title": "AlphaSynthCPU 1000",
                    "evidence": [{"kind": "publisher_document", "source": "5a-synthetic-catalog-seeder", "rights": "synthetic", "terms": None, "retrieved_at": "2026-01-01T00:00:00Z"}],
                }
            ],
            "hw_revisions": [
                {
                    "revision_id": "uad-hw-rev:alphasynthcpu-1000-r1",
                    "product_id": "uad-hw-prod:alphasynthsilicon-alphasynthcpu-1000",
                    "revision_label": "R1",
                    "revision_status": "evidenced",
                    "evidence": [{"kind": "publisher_document", "source": "5a-synthetic-catalog-seeder", "rights": "synthetic", "terms": None, "retrieved_at": "2026-01-01T00:00:00Z"}],
                }
            ],
            "sw_products": [
                {
                    "product_id": "66666666-6666-4666-8666-666666666666",
                    "publisher": "AlphaSynthSoft",
                    "product_name": "AlphaSynthAgent",
                    "family": "runtime",
                    "lifecycle_state": "active",
                    "verification_state": "unverified",
                    "source_id": "synthetic-5a",
                    "source_record_id": "5a:alphasynthsoft:alphasynthagent:1.0.0",
                    "created_at": NOW,
                }
            ],
            "sw_releases": [
                {
                    "release_id": "77777777-7777-4777-8777-777777777777",
                    "product_id": "66666666-6666-4666-8666-666666666666",
                    "edition_id": "88888888-8888-4888-8888-888888888888",
                    "edition_name": "Standard",
                    "version": "1.0.0",
                    "version_scheme": "semver",
                    "build": None,
                    "release_date": None,
                    "lifecycle_state": "active",
                    "verification_state": "unverified",
                    "source_id": "synthetic-5a",
                    "source_record_id": "5a:alphasynthsoft:alphasynthagent:1.0.0",
                    "created_at": NOW,
                }
            ],
        }

    def cursor(self) -> _MockPgCursor:
        return _MockPgCursor(self)

    def transaction(self) -> _MockTxContext:
        return _MockTxContext(self)


def _make_pg_http_bff_harness():
    conn = _MockPgConnection()
    tx_manager = PgTxManager(conn=conn)
    backend = PgBackedRuntimeBackend(tx_manager, clock=lambda: NOW)

    es_priv, es_pub = generate_es256_keypair("alpha-es256")
    rs_priv, rs_pub = generate_rs256_keypair("alpha-rs256", use_cache=True)
    keyring = JwkKeyring(
        [
            JwkRecord("alpha-es256", "ES256", es_pub, NOW - timedelta(hours=1), NOW + timedelta(days=1), rollover_grace_seconds=300, private_key=es_priv),
            JwkRecord("alpha-rs256", "RS256", rs_pub, NOW - timedelta(hours=1), NOW + timedelta(days=1), rollover_grace_seconds=300, private_key=rs_priv),
        ]
    )
    provider = OidcStubProvider(
        issuer=ISSUER,
        audience=AUDIENCE,
        keyring=keyring,
        clock=lambda: NOW,
        clients=_default_oidc_clients(),
    )
    verifier = OidcJwtVerifier(
        expected_issuer=ISSUER,
        expected_audience=AUDIENCE,
        keyring=keyring,
        identity_store=backend.credential_store,
    )
    api_app = backend.build_api_app(verifier=verifier, budget_limiter=BudgetLimiter(), clock=lambda: NOW)
    worker = backend.build_worker(clock=lambda: NOW)
    bff_app = DashboardBffApp(
        default_tenant_id=DEFAULT_TENANT_A,
        authorized_tenants={DEFAULT_TENANT_A},
        auto_provision_session=True,
        hardware_catalog_store=backend.hardware_catalog_store,  # type: ignore[arg-type]
        software_catalog_store=backend.software_catalog_store,  # type: ignore[arg-type]
        readiness_check=backend.check_ready,
        clock=lambda: NOW,
    )
    return {
        "conn": conn,
        "backend": backend,
        "provider": provider,
        "api": api_app,
        "worker": worker,
        "bff": bff_app,
    }


def _issue_token(provider: OidcStubProvider, client_id: str) -> str:
    st, _, raw = provider.dispatch(
        "POST",
        "/oauth/token",
        headers={"Content-Type": "application/json"},
        body=json.dumps({"grant_type": "client_credentials", "client_id": client_id}).encode("utf-8"),
    )
    assert st == 200
    return json.loads(raw.decode("utf-8"))["access_token"]


def _valid_envelope(source_record_id: str = "pg-mock-rec-001", tenant_id: str = DEFAULT_TENANT_A) -> dict[str, Any]:
    digest = hashlib.sha256(f"{DEFAULT_SOURCE_A}\x1f{source_record_id}".encode("utf-8")).hexdigest()
    now_iso = NOW.strftime("%Y-%m-%dT%H:%M:%SZ")
    return {
        "tenant_id": tenant_id,
        "device_id": DEFAULT_DEVICE_A,
        "observation_id": str(uuid.uuid4()),
        "idempotency_key": f"uad-idem-v1/{tenant_id}/{digest}",
        "source_id": DEFAULT_SOURCE_A,
        "source_record_id": source_record_id,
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


def test_pg_backend_http_ingest_worker_read_and_bff_end_to_end() -> None:
    h = _make_pg_http_bff_harness()
    col_token = _issue_token(h["provider"], "collector-a")
    user_a_token = _issue_token(h["provider"], "user-a")
    user_b_token = _issue_token(h["provider"], "user-b")
    revoked_token = _issue_token(h["provider"], "collector-revoked")

    # 1. Operational probes return 200
    assert h["api"].dispatch("GET", "/healthz").status == 200
    assert h["api"].dispatch("GET", "/readyz").status == 200
    assert h["bff"].dispatch("GET", "/healthz").status == 200
    assert h["bff"].dispatch("GET", "/readyz").status == 200

    # 2. Ingest observation -> PgObservationSink
    env = _valid_envelope()
    batch_body = json.dumps({"batch_version": "1.0.0", "batch_id": str(uuid.uuid4()), "observations": [env]}).encode("utf-8")
    ing_resp = h["api"].dispatch(
        "POST",
        "/v1/observations:batch",
        headers={
            "Authorization": f"Bearer {col_token}",
            "Content-Type": "application/json",
            "X-Request-Id": REQ_ID,
            "X-Tenant-Id": DEFAULT_TENANT_A,
        },
        body=batch_body,
    )
    assert ing_resp.status == 202
    assert ing_resp.json()["receipt"]["counts"]["accepted"] == 1
    assert len(h["conn"].db["outbox"]) == 1

    # Duplicate & conflict checks via PgObservationSink.stored_digests
    dup_resp = h["api"].dispatch(
        "POST",
        "/v1/observations:batch",
        headers={
            "Authorization": f"Bearer {col_token}",
            "Content-Type": "application/json",
            "X-Request-Id": REQ_ID,
            "X-Tenant-Id": DEFAULT_TENANT_A,
        },
        body=batch_body,
    )
    assert dup_resp.status == 202
    assert dup_resp.json()["receipt"]["counts"]["duplicate"] == 1

    mutated = copy.deepcopy(env)
    mutated["raw_value"] = {"field_name": "cpu_model", "label": "MutatedCPU"}
    conf_resp = h["api"].dispatch(
        "POST",
        "/v1/observations:batch",
        headers={
            "Authorization": f"Bearer {col_token}",
            "Content-Type": "application/json",
            "X-Request-Id": REQ_ID,
            "X-Tenant-Id": DEFAULT_TENANT_A,
        },
        body=json.dumps({"batch_version": "1.0.0", "batch_id": str(uuid.uuid4()), "observations": [mutated]}).encode("utf-8"),
    )
    assert conf_resp.status == 202
    assert conf_resp.json()["receipt"]["counts"]["conflict"] == 1

    # 3. Drain via IngestWorkerLoop -> PgProjectionWriter
    outcomes = h["worker"].drain([DEFAULT_TENANT_B, DEFAULT_TENANT_A])
    assert len(outcomes) == 1
    assert outcomes[0]["status"] == "acked"
    assert len(h["conn"].db["observations"]) == 1

    # 4. Query private observations via ApiRuntimeApp -> PgTenantReadRepo
    obs_resp = h["api"].dispatch(
        "GET",
        f"/api/v1/tenants/{DEFAULT_TENANT_A}/observations",
        headers={
            "Authorization": f"Bearer {user_a_token}",
            "X-Request-Id": REQ_ID,
            "X-Tenant-Id": DEFAULT_TENANT_A,
        },
    )
    assert obs_resp.status == 200
    items = obs_resp.json()["items"]
    assert len(items) == 1
    assert items[0]["source_record_id"] == "pg-mock-rec-001"
    assert items[0]["normalized_value"]["field_name"] == "cpu_model"

    # Cross-tenant read denied (403) and Tenant B has 0 observations
    cross_resp = h["api"].dispatch(
        "GET",
        f"/api/v1/tenants/{DEFAULT_TENANT_A}/observations",
        headers={
            "Authorization": f"Bearer {user_b_token}",
            "X-Request-Id": REQ_ID,
            "X-Tenant-Id": DEFAULT_TENANT_B,
        },
    )
    assert cross_resp.status == 403
    assert cross_resp.headers["Content-Type"] == PROBLEM_MEDIA_TYPE
    b_own_resp = h["api"].dispatch(
        "GET",
        f"/api/v1/tenants/{DEFAULT_TENANT_B}/observations",
        headers={
            "Authorization": f"Bearer {user_b_token}",
            "X-Request-Id": REQ_ID,
            "X-Tenant-Id": DEFAULT_TENANT_B,
        },
    )
    assert b_own_resp.status == 200
    assert b_own_resp.json()["items"] == []

    # Revoked collector credential denied with 401 without audit_reason leak
    rev_resp = h["api"].dispatch(
        "POST",
        "/v1/observations:batch",
        headers={
            "Authorization": f"Bearer {revoked_token}",
            "Content-Type": "application/json",
            "X-Request-Id": REQ_ID,
            "X-Tenant-Id": DEFAULT_TENANT_A,
        },
        body=batch_body,
    )
    assert rev_resp.status == 401
    doc = validate_problem_document(rev_resp.json())
    assert "credential_revoked" not in json.dumps(doc.to_dict())

    # 5. Shared catalog reads via ApiRuntimeApp -> PgCatalogReadRepo
    hw_resp = h["api"].dispatch(
        "GET",
        "/api/v1/hardware/catalog/products",
        headers={"Authorization": f"Bearer {user_a_token}", "X-Request-Id": REQ_ID},
    )
    assert hw_resp.status == 200
    assert hw_resp.json()["items"][0]["title"] == "AlphaSynthCPU 1000"

    sw_resp = h["api"].dispatch(
        "GET",
        "/api/v1/software/catalog/products",
        headers={"Authorization": f"Bearer {user_a_token}", "X-Request-Id": REQ_ID},
    )
    assert sw_resp.status == 200
    assert sw_resp.json()["items"][0]["name"] == "AlphaSynthAgent"

    # 6. Dashboard BFF SSR checks wired to PG-backed catalog stores
    inv_resp = h["bff"].dispatch("GET", "/inventory")
    assert inv_resp.status == 200
    assert DEFAULT_TENANT_A not in inv_resp.text()
    assert "Private Tenant Inventory" in inv_resp.text()

    cookie = inv_resp.headers["Set-Cookie"].split(";", 1)[0]
    hw_ssr = h["bff"].dispatch("GET", "/catalog/hardware", headers={"Cookie": cookie})
    assert hw_ssr.status == 200
    assert "AlphaSynthCPU 1000" in hw_ssr.text()

    sw_ssr = h["bff"].dispatch("GET", "/catalog/software", headers={"Cookie": cookie})
    assert sw_ssr.status == 200
    assert "AlphaSynthAgent" in sw_ssr.text()


def test_dockerfile_smoke_script_and_alpha_live_lab_workflow_contract() -> None:
    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()

    dockerfile = ROOT / "deploy" / "compose" / "alpha-live-lab" / "Dockerfile.python"
    df_text = dockerfile.read_text(encoding="utf-8")
    assert "FROM python:3.12-slim" in df_text
    assert "psycopg[binary]" in df_text
    assert "USER 65532:65532" in df_text
    assert "services.runtime.pg_backend" in df_text

    smoke_path = ROOT / "deploy" / "compose" / "alpha-live-lab" / "smoke_live_compose.py"
    smoke_text = smoke_path.read_text(encoding="utf-8")
    ast.parse(smoke_text)
    for port in ("18090", "18082", "18080", "18081"):
        assert port in smoke_text

    wf_path = ROOT / ".github" / "workflows" / "alpha-live-lab.yml"
    wf_text = wf_path.read_text(encoding="utf-8")
    assert re.search(r"^permissions:\s*$", wf_text, re.M)
    assert len(re.findall(r"^\s*contents:\s*read\s*$", wf_text, re.M)) >= 2
    assert "runs-on: ubuntu-24.04" in wf_text
    uses_lines = [line for line in wf_text.splitlines() if re.search(r"uses:\s*\S", line)]
    assert len(uses_lines) == 2
    for line in uses_lines:
        m = re.search(r"uses:\s*(actions/(?:checkout|setup-python))@([0-9a-f]{40})", line)
        assert m, f"action must be SHA-pinned actions/checkout or actions/setup-python: {line}"
    assert "docker compose -f deploy/compose/alpha-live-lab/compose.yaml config -q" in wf_text
    assert "docker compose -f deploy/compose/alpha-live-lab/compose.yaml build oidc-stub" in wf_text
    assert "docker compose -f deploy/compose/alpha-live-lab/compose.yaml up -d --build --wait" in wf_text
    assert "python3 -B deploy/compose/alpha-live-lab/smoke_live_compose.py" in wf_text
    assert "docker compose -f deploy/compose/alpha-live-lab/compose.yaml down -v" in wf_text
    assert "secrets" not in wf_text
    assert "collector-agent-boinc-heartbeat" in smoke_text

    compose_text = (ROOT / "deploy" / "compose" / "alpha-live-lab" / "compose.yaml").read_text(encoding="utf-8")
    assert len(re.findall(r"^\s+build:\s*$", compose_text, re.M)) == 1
    assert "/run/uad-worker/ready" in compose_text
