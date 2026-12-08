"""Offline contract and NC-01..NC-08 E2E tests for Phase C PR 1 Alpha Live-Lab.

100% offline (zero external network, zero Docker, zero live PostgreSQL required).
Pure Python 3.12+ stdlib + pytest only.
"""
from __future__ import annotations

import copy
from datetime import datetime, timedelta, timezone
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import socket
import sys
import threading
from typing import Any
import uuid

import pytest

ROOT = Path(__file__).resolve().parents[2]
_SHELL_DIR = ROOT / "apps" / "dashboard" / "architecture" / "shell"
for _candidate in (str(ROOT), str(ROOT / "packages"), str(_SHELL_DIR)):
    if _candidate not in sys.path:
        sys.path.insert(0, _candidate)

import dashboard_security  # noqa: E402
from apps.dashboard_bff.server import DashboardBffApp, SESSION_COOKIE_NAME  # noqa: E402
from services.api.architecture.contracts import (  # noqa: E402
    PROBLEM_MEDIA_TYPE,
    validate_problem_document,
)
from services.api.auth.identity.models import (  # noqa: E402
    IdentityRecord,
    PrincipalType,
)
from services.api.auth.identity.resolver import StubIdentityStore  # noqa: E402
from services.api.auth.policy import (  # noqa: E402
    AuthorizationPolicyEngine,
    EnrollmentRecord,
    MembershipRecord,
    StubEnrollmentStore,
    StubMembershipStore,
    StubObjectStore,
)
from services.api.limits.budgets.limits_budgets import BudgetLimiter  # noqa: E402
from services.ingest.queue.durable.durable_queue import Lease  # noqa: E402
from services.runtime.http_server import (  # noqa: E402
    ApiRuntimeApp,
    InMemoryObservationSink,
    InMemoryTenantStore,
)
from services.runtime.live_lab import (  # noqa: E402
    CatalogSeedingError,
    DrillSafetyError,
    IngestWorkerLoop,
    ObservabilityGuardError,
    run_4a_backup_restore_tombstone_drill,
    seed_5a_synthetic_catalog,
    validate_obs_telemetry_guard,
)
from services.runtime.oidc_jwks import (  # noqa: E402
    JwkKeyring,
    JwkRecord,
    OidcJwtVerifier,
    OidcStubProvider,
    b64url_encode,
    generate_es256_keypair,
    generate_rs256_keypair,
    sign_jwt,
)
from uad_runtime import PluginRegistry  # noqa: E402
from uad_transport import TransportError, TransportErrorCode  # noqa: E402
from uad_transport.f2_emulators import (  # noqa: E402
    BoincLoopbackEmulator,
    FahBastetLoopbackEmulator,
    FleetLoopbackEmulator,
)
from uad_transport.loopback import (  # noqa: E402
    LoopbackBoincTransport,
    LoopbackFahBastetClient,
    LoopbackFleetRestTransport,
)

COMPOSE_DIR = ROOT / "deploy" / "compose" / "alpha-live-lab"
COMPOSE_YAML_PATH = COMPOSE_DIR / "compose.yaml"
DIGESTS_LOCK_PATH = COMPOSE_DIR / "image-digests.lock.json"
README_PATH = COMPOSE_DIR / "README.md"
ALPHA_RECEIPT_PATH = ROOT / "tests" / "fixtures" / "release" / "e20-wp04" / "receipt.json"
ALPHA_EVAL_PATH = ROOT / "tests" / "contracts" / "e20_wp04_and_verify_restricted_alpha_release_checklist.py"

NOW = datetime(2026, 6, 1, 12, 0, 0, tzinfo=timezone.utc)
ISSUER = "https://oidc.uad.synthetic.example"
AUDIENCE = "uad-api"
TENANT_A = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
TENANT_B = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
DEVICE_A = "11111111-1111-4111-8111-111111111111"
DEVICE_B = "22222222-2222-4222-8222-222222222222"
SOURCE_A = "33333333-3333-4333-8333-333333333333"
CONSENT_EVENT_A = "44444444-4444-4444-8444-444444444444"
REQ_ID = "req-alpha-live-lab-0001"


def _load_module(name: str, path: Path) -> Any:
    if name in sys.modules:
        return sys.modules[name]
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


CANON_NORM = _load_module(
    "uad_canonical_normalizer_test_alpha",
    ROOT / "services" / "ingest" / "normalize" / "canonical" / "canonical_normalizer.py",
)
BOINC_RPC = _load_module(
    "uad_boinc_rpc_client_test_alpha",
    ROOT / "collectors" / "boinc" / "boinc-rpc-api-integration" / "boinc_rpc_client.py",
)


# ---------------------------------------------------------------------------
# Minimal stdlib YAML parser for compose.yaml (zero third-party PyYAML needed)
# ---------------------------------------------------------------------------


def _parse_yaml_scalar(raw: str) -> Any:
    val = raw.strip()
    if val in {"true", "True"}:
        return True
    if val in {"false", "False"}:
        return False
    if val in {"null", "~"}:
        return None
    if (val.startswith('"') and val.endswith('"')) or (val.startswith("'") and val.endswith("'")):
        return val[1:-1]
    if val.startswith("[") and val.endswith("]"):
        inner = val[1:-1].strip()
        if not inner:
            return []
        return [_parse_yaml_scalar(part) for part in inner.split(",")]
    if re.fullmatch(r"-?\d+", val):
        return int(val)
    return val


def _parse_compose_yaml(text: str) -> dict[str, Any]:
    """Parse indentation-based YAML subset used in compose.yaml."""
    lines: list[tuple[int, str]] = []
    for raw_line in text.splitlines():
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        indent = len(raw_line) - len(raw_line.lstrip(" "))
        lines.append((indent, stripped))

    anchors: dict[str, dict[str, Any]] = {}

    def parse_block(idx: int, min_indent: int) -> tuple[Any, int]:
        if idx >= len(lines):
            return {}, idx
        base_indent, first = lines[idx]
        if first.startswith("- "):
            arr: list[Any] = []
            while idx < len(lines) and lines[idx][0] == base_indent and lines[idx][1].startswith("- "):
                item_str = lines[idx][1][2:].strip()
                arr.append(_parse_yaml_scalar(item_str))
                idx += 1
            return arr, idx

        mapping: dict[str, Any] = {}
        while idx < len(lines):
            indent, content = lines[idx]
            if indent < min_indent:
                break
            if indent > base_indent:
                break
            if content.startswith("- "):
                break
            key, _, rest = content.partition(":")
            key = key.strip()
            rest = rest.strip()
            idx += 1
            if rest.startswith("&"):
                anchor_name = rest[1:].strip()
                val, idx = parse_block(idx, indent + 1)
                if isinstance(val, dict):
                    anchors[anchor_name] = copy.deepcopy(val)
                mapping[key] = val
            elif key == "<<" and rest.startswith("*"):
                anchor_name = rest[1:].strip()
                for ak, av in anchors.get(anchor_name, {}).items():
                    mapping.setdefault(ak, copy.deepcopy(av))
            elif rest == "":
                if idx < len(lines) and lines[idx][0] > indent:
                    val, idx = parse_block(idx, indent + 1)
                else:
                    val = {}
                mapping[key] = val
            else:
                mapping[key] = _parse_yaml_scalar(rest)
        return mapping, idx

    parsed, _ = parse_block(0, 0)
    return parsed


# ---------------------------------------------------------------------------
# 1. Compose YAML, image-digests.lock.json, and README security checks
# ---------------------------------------------------------------------------


def test_compose_yaml_and_image_digests_lock_security_contract() -> None:
    assert COMPOSE_YAML_PATH.is_file()
    assert DIGESTS_LOCK_PATH.is_file()
    assert README_PATH.is_file()
    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()

    compose = _parse_compose_yaml(COMPOSE_YAML_PATH.read_text(encoding="utf-8"))
    services = compose["services"]
    expected_services = {
        "postgres",
        "oidc-stub",
        "ingest-gateway",
        "ingest-worker",
        "api",
        "dashboard",
        "source-emulators",
        "collector-agent",
        "obs-guard",
    }
    assert set(services) == expected_services

    # Internal bridge network
    net = compose["networks"]["uad_alpha_lab"]
    assert net["driver"] == "bridge"
    assert net["internal"] is True

    published_ports: list[str] = []
    for svc_name, svc in services.items():
        assert svc["restart"] == "no", f"{svc_name} must set restart: no"
        assert "uad_alpha_lab" in svc.get("networks", [])
        for port in svc.get("ports", []):
            assert isinstance(port, str) and port.startswith("127.0.0.1:"), (
                f"{svc_name} published non-loopback port {port!r}"
            )
            published_ports.append(port)

        if svc_name != "postgres":
            assert svc["user"] == "65532:65532", f"{svc_name} must run as 65532:65532"
            assert svc["read_only"] is True, f"{svc_name} must set read_only: true"
            tmpfs_entries = svc.get("tmpfs", [])
            assert any(str(t).startswith("/tmp") for t in tmpfs_entries)

    assert "127.0.0.1:18080:8080" in services["api"]["ports"]
    assert "127.0.0.1:18081:8081" in services["dashboard"]["ports"]
    assert any(str(t).startswith("/run/uad-api") for t in services["api"]["tmpfs"])
    assert any(str(t).startswith("/run/uad-dashboard") for t in services["dashboard"]["tmpfs"])
    assert "/healthz" in str(services["api"]["healthcheck"]["test"])
    assert "/readyz" in str(services["api"]["healthcheck"]["test"])
    assert "/healthz" in str(services["dashboard"]["healthcheck"]["test"])
    assert "/readyz" in str(services["dashboard"]["healthcheck"]["test"])
    assert services["obs-guard"]["profiles"] == ["obs"]
    assert len(published_ports) >= 8

    # Option A zero-cascade lockfile
    lock = json.loads(DIGESTS_LOCK_PATH.read_text(encoding="utf-8"))
    assert lock["option"] == "A-zero-cascade"
    assert lock["source_manifest_ref"] == "deploy/images/image-manifest.json"
    assert lock["operational_approval_granted"] is False
    assert lock["synthetic_only"] is True
    assert set(lock["services"]) == expected_services
    for svc_name, entry in lock["services"].items():
        assert re.fullmatch(r"^sha256:[0-9a-f]{64}$", entry["digest"]), svc_name
        assert entry["image_ref"] == services[svc_name]["image"]

    readme_text = README_PATH.read_text(encoding="utf-8")
    assert "127.0.0.1" in readme_text
    assert "operational_approval_granted: false" in readme_text


# ---------------------------------------------------------------------------
# 2. 5A Catalog Seeder (positive, quarantine, unit-column rejection)
# ---------------------------------------------------------------------------


class _FakeCursor:
    def __init__(self, executed: list[tuple[str, Any]]) -> None:
        self.executed = executed

    def __enter__(self) -> _FakeCursor:
        return self

    def __exit__(self, *args: object) -> None:
        return None

    def execute(self, sql: str, params: Any = None) -> None:
        self.executed.append((sql.strip(), params))


class _FakeConn:
    def __init__(self) -> None:
        self.executed: list[tuple[str, Any]] = []

    def cursor(self) -> _FakeCursor:
        return _FakeCursor(self.executed)


def test_5a_catalog_seeder_positive_quarantine_and_unit_rejection() -> None:
    conn = _FakeConn()
    res = seed_5a_synthetic_catalog(
        conn,
        hw_entries=[
            {
                "manufacturer": "SyntheticSilicon",
                "model_name": "SynthCPU 9000",
                "category": "cpu",
                "rights_basis": "synthetic",
                "specs": {"cores": 8},
            },
            {
                "manufacturer": "ClearedVendor",
                "model_name": "ClearedGPU X1",
                "category": "gpu",
                "rights_basis": "cleared",
                "terms": "CC0-1.0",
            },
            {
                "manufacturer": "UnverifiedVendor",
                "model_name": "MissingRightsModel",
                "rights_basis": "unknown",
            },
            {
                "manufacturer": "MissingTermsVendor",
                "model_name": "ClearedWithoutTerms",
                "rights_basis": "cleared",
            },
        ],
        sw_entries=[
            {
                "publisher": "SyntheticSoft",
                "product_name": "SynthAgent",
                "version": "1.2.3",
                "rights_basis": "synthetic",
            },
            {
                "publisher": "UnverifiedSoft",
                "product_name": "NoRightsApp",
            },
        ],
    )
    assert res["hw_inserted"] == 2
    assert res["sw_inserted"] == 1
    assert res["hw_quarantined"] == 2
    assert res["sw_quarantined"] == 1
    assert len(res["quarantined"]) == 3
    sql_joined = "\n".join(sql for sql, _ in conn.executed)
    assert "SET LOCAL ROLE uad_hw_catalog_writer" in sql_joined
    assert "SET LOCAL ROLE uad_sw_catalog_writer" in sql_joined
    assert "MissingRightsModel" not in sql_joined
    assert "NoRightsApp" not in sql_joined

    for bad_key in ("serial_number", "device_id", "tenant_id", "raw_payload", "raw_value"):
        bad_conn = _FakeConn()
        with pytest.raises(CatalogSeedingError) as exc_info:
            seed_5a_synthetic_catalog(
                bad_conn,
                hw_entries=[
                    {
                        "manufacturer": "BadVendor",
                        "model_name": "BadModel",
                        "rights_basis": "synthetic",
                        bad_key: "forbidden-value",
                    }
                ],
                sw_entries=[],
            )
        assert exc_info.value.code == "unit_column_rejected"
        assert bad_conn.executed == []


# ---------------------------------------------------------------------------
# 3. IngestWorkerLoop offline unit test
# ---------------------------------------------------------------------------


def test_ingest_worker_loop_drains_normalizes_projects_and_acks() -> None:
    calls: list[tuple[str, Any]] = []
    env_id = str(uuid.uuid4())

    class _MockQueue:
        def __init__(self) -> None:
            self.leased = False
            self.acked: list[Lease] = []
            self.nacked: list[tuple[Lease, str]] = []

        def lease_fair(self, worker_id: str, tenant_ids: list[str]) -> Lease | None:
            if self.leased:
                return None
            self.leased = True
            return Lease(
                message_id=1,
                token="tok-1",
                envelope_id=env_id,
                tenant_id=TENANT_A,
                device_id=DEVICE_A,
                source_namespace="boinc",
                attempts=1,
                expires_at=NOW.timestamp() + 30.0,
            )

        def apply_once(self, consumer: str, lease: Lease, effect: Any) -> bool:
            calls.append(("apply_once", consumer))
            effect(object())
            return True

        def ack(self, lease: Lease) -> bool:
            self.acked.append(lease)
            return True

        def nack(self, lease: Lease, error: str) -> bool:
            self.nacked.append((lease, error))
            return True

    class _MockWriter:
        def write_observation(self, tenant_id: str, record: dict[str, Any], *, conn: Any = None) -> None:
            calls.append(("write_observation", record["schema_version"]))

        def write_observation_history(self, tenant_id: str, record: dict[str, Any], *, conn: Any = None) -> None:
            calls.append(("write_observation_history", record["attribute"]))

        def write_observation_history_monthly(self, tenant_id: str, record: dict[str, Any], *, conn: Any = None) -> None:
            calls.append(("write_observation_history_monthly", record["revision"]))

    mock_queue = _MockQueue()
    worker = IngestWorkerLoop(
        tx_manager=None,  # type: ignore[arg-type]
        queue=mock_queue,  # type: ignore[arg-type]
        projection_writer=_MockWriter(),  # type: ignore[arg-type]
        envelope_loader=lambda lease: {
            "envelope_id": lease.envelope_id,
            "tenant_id": lease.tenant_id,
            "device_id": lease.device_id,
            "source_id": SOURCE_A,
            "source_record_id": "boinc-host-1",
            "observed_at": NOW,
            "ingested_at": NOW,
            "collector_version": "1.0.0",
            "schema_version": "2.0.0",
            "raw_value": {"field_name": "cpu_model", "label": "SynthCPU 9000"},
        },
    )
    outcomes = worker.drain([TENANT_A])
    assert len(outcomes) == 1
    assert outcomes[0]["status"] == "acked"
    assert outcomes[0]["applied"] is True
    assert outcomes[0]["acked"] is True
    assert len(mock_queue.acked) == 1
    assert mock_queue.nacked == []
    assert ("write_observation", "1.0.0") in calls
    assert ("write_observation_history", "cpu_model") in calls
    assert ("write_observation_history_monthly", 1) in calls


# ---------------------------------------------------------------------------
# 4. Observability telemetry guard positive + negative controls
# ---------------------------------------------------------------------------


def _sample_valid_log(*, severity: str = "INFO", error_code: str = "NONE", outcome: str = "success") -> dict[str, Any]:
    return {
        "schema_version": "1.0.0",
        "timestamp_utc": "2026-06-01T12:00:00Z",
        "component": "ingest",
        "severity": severity,
        "error_code": error_code,
        "correlation_id": "corr:ingest:0123456789abcdef",
        "audit_ref": None,
        "outcome": outcome,
        "message": "Processed synthetic observation batch",
        "bounded_context": {
            "stage": "project",
            "source_namespace": "boinc",
            "environment": "local_lab_synthetic",
            "collection_boundary": "ops_shared",
            "passive_discovery_only": True,
            "sink_status": "active",
            "byte_size": 320,
        },
    }


def test_obs_telemetry_guard_positive_and_negative_controls() -> None:
    valid_series = [
        {
            "name": "uad_ops_ingestion_outcomes_total",
            "labels": {"stage": "receive", "outcome": "accepted", "source_namespace": "boinc"},
            "value": 1,
        }
    ]
    res = validate_obs_telemetry_guard(valid_series, [_sample_valid_log()])
    assert res["ok"] is True
    assert res["series_count"] == 1
    assert res["log_count"] == 1

    # Exceed 512 series cap
    too_many = [
        {"name": "uad_ops_ingestion_outcomes_total", "labels": {"stage": f"s{i}"}}
        for i in range(513)
    ]
    with pytest.raises(ObservabilityGuardError) as exc_cap:
        validate_obs_telemetry_guard(too_many, [])
    assert any("512" in v for v in exc_cap.value.violations)

    # > 4 labels per metric
    with pytest.raises(ObservabilityGuardError):
        validate_obs_telemetry_guard(
            [{"name": "m", "labels": {"a": "1", "b": "2", "c": "3", "d": "4", "e": "5"}}],
            [],
        )

    # Forbidden high-cardinality labels
    for bad_label in ("tenant_id", "device_id", "serial_number"):
        with pytest.raises(ObservabilityGuardError):
            validate_obs_telemetry_guard(
                [{"name": "uad_ops_queue_depth", "labels": {bad_label: "val"}}],
                [],
            )

    # Log negative controls
    bad_passive = _sample_valid_log()
    bad_passive["bounded_context"]["passive_discovery_only"] = False
    with pytest.raises(ObservabilityGuardError):
        validate_obs_telemetry_guard([], [bad_passive])

    bad_size = _sample_valid_log()
    bad_size["bounded_context"]["byte_size"] = 2049
    with pytest.raises(ObservabilityGuardError):
        validate_obs_telemetry_guard([], [bad_size])

    bad_err = _sample_valid_log(severity="ERROR", error_code="NONE", outcome="error")
    with pytest.raises(ObservabilityGuardError):
        validate_obs_telemetry_guard([], [bad_err])


# ---------------------------------------------------------------------------
# 5. In-process NC-01..NC-08 E2E Suite
# ---------------------------------------------------------------------------


def _build_e2e_harness(
    *,
    budget_limiter: BudgetLimiter | None = None,
    revoke_membership: bool = False,
):
    es_priv, es_pub = generate_es256_keypair("alpha-es-1")
    rs_priv, rs_pub = generate_rs256_keypair("alpha-rs-1", use_cache=True)
    keyring = JwkKeyring(
        [
            JwkRecord(
                "alpha-es-1",
                "ES256",
                es_pub,
                NOW - timedelta(hours=1),
                NOW + timedelta(hours=24),
                rollover_grace_seconds=300,
                private_key=es_priv,
            ),
            JwkRecord(
                "alpha-rs-1",
                "RS256",
                rs_pub,
                NOW - timedelta(hours=1),
                NOW + timedelta(hours=24),
                rollover_grace_seconds=300,
                private_key=rs_priv,
            ),
        ]
    )
    identity_store = StubIdentityStore(
        {
            "sess-user-a": IdentityRecord(
                credential_id="sess-user-a",
                principal_type=PrincipalType.INTERACTIVE_USER,
                tenant_id=TENANT_A,
                subject_id="user-a",
            ),
            "sess-user-b": IdentityRecord(
                credential_id="sess-user-b",
                principal_type=PrincipalType.INTERACTIVE_USER,
                tenant_id=TENANT_B,
                subject_id="user-b",
            ),
            "cred-col-a": IdentityRecord(
                credential_id="cred-col-a",
                principal_type=PrincipalType.COLLECTOR_SERVICE,
                tenant_id=TENANT_A,
                device_id=DEVICE_A,
            ),
            "cred-col-revoked": IdentityRecord(
                credential_id="cred-col-revoked",
                principal_type=PrincipalType.COLLECTOR_SERVICE,
                tenant_id=TENANT_A,
                device_id=DEVICE_A,
                revoked=True,
            ),
        }
    )
    membership_store = StubMembershipStore(
        {
            "user-a": MembershipRecord(
                subject_id="user-a",
                tenant_id=TENANT_A,
                role="admin",
                revoked=revoke_membership,
            ),
            "user-b": MembershipRecord(
                subject_id="user-b",
                tenant_id=TENANT_B,
                role="admin",
            ),
        }
    )
    enrollment_store = StubEnrollmentStore(
        {
            "cred-col-a": EnrollmentRecord(
                credential_id="cred-col-a",
                collector_id="col-boinc-a",
                tenant_id=TENANT_A,
                device_id=DEVICE_A,
                enrolled=True,
            ),
            "cred-col-revoked": EnrollmentRecord(
                credential_id="cred-col-revoked",
                collector_id="col-boinc-revoked",
                tenant_id=TENANT_A,
                device_id=DEVICE_A,
                enrolled=False,
            ),
        }
    )
    policy_engine = AuthorizationPolicyEngine(
        object_store=StubObjectStore(),
        membership_store=membership_store,
        enrollment_store=enrollment_store,
        now=NOW,
    )
    verifier = OidcJwtVerifier(
        expected_issuer=ISSUER,
        expected_audience=AUDIENCE,
        keyring=keyring,
        identity_store=identity_store,
    )
    provider = OidcStubProvider(
        issuer=ISSUER,
        audience=AUDIENCE,
        keyring=keyring,
        clock=lambda: NOW,
        clients={
            "user-a": {
                "alg": "ES256",
                "claims": {
                    "principal_type": "interactive_user",
                    "sub": "user-a",
                    "session_id": "sess-user-a",
                    "auth_method": "oidc_pkce",
                    "tenant_id": TENANT_A,
                    "scopes": [
                        "tenant:read",
                        "tenant:write",
                        "tenant:admin",
                        "catalog:read",
                        "consent:read",
                        "consent:write",
                    ],
                },
            },
            "collector-a": {
                "alg": "RS256",
                "claims": {
                    "principal_type": "collector_service",
                    "collector_id": "col-boinc-a",
                    "device_id": DEVICE_A,
                    "credential_id": "cred-col-a",
                    "collector_type": "boinc",
                    "tenant_id": TENANT_A,
                    "scopes": ["tenant:read", "ingest:write", "catalog:read"],
                },
            },
            "collector-revoked": {
                "alg": "RS256",
                "claims": {
                    "principal_type": "collector_service",
                    "collector_id": "col-boinc-revoked",
                    "device_id": DEVICE_A,
                    "credential_id": "cred-col-revoked",
                    "collector_type": "boinc",
                    "tenant_id": TENANT_A,
                    "scopes": ["ingest:write"],
                },
            },
        },
    )
    sink = InMemoryObservationSink()
    tenant_store = InMemoryTenantStore()
    api_app = ApiRuntimeApp(
        verifier=verifier,
        policy_engine=policy_engine,
        budget_limiter=budget_limiter or BudgetLimiter(),
        tenant_backend=tenant_store,
        clock=lambda: NOW,
    )
    # Replace observations_endpoint sink reference so we can inspect sink.count()
    api_app.observations_endpoint.sink = sink
    bff_app = DashboardBffApp(
        default_tenant_id=TENANT_A,
        authorized_tenants={TENANT_A},
        auto_provision_session=True,
        clock=lambda: NOW,
    )
    return {
        "provider": provider,
        "verifier": verifier,
        "identity_store": identity_store,
        "keyring": keyring,
        "api": api_app,
        "bff": bff_app,
        "sink": sink,
        "es_priv": es_priv,
    }


def _issue_token(provider: OidcStubProvider, client_id: str) -> str:
    body = json.dumps({"grant_type": "client_credentials", "client_id": client_id}).encode("utf-8")
    status, _, raw = provider.dispatch(
        "POST",
        "/oauth/token",
        headers={"Content-Type": "application/json"},
        body=body,
    )
    assert status == 200
    return json.loads(raw.decode("utf-8"))["access_token"]


def _valid_v2_envelope(
    *,
    tenant_id: str = TENANT_A,
    device_id: str = DEVICE_A,
    source_record_id: str = "boinc-host-001",
    raw_value: dict[str, Any] | None = None,
    normalized_value: dict[str, Any] | None = None,
    catalog_id: str | None = None,
    match_confidence: float | None = None,
    quality: dict[str, Any] | None = None,
) -> dict[str, Any]:
    digest = hashlib.sha256(f"{SOURCE_A}\x1f{source_record_id}".encode("utf-8")).hexdigest()
    env: dict[str, Any] = {
        "tenant_id": tenant_id,
        "device_id": device_id,
        "observation_id": str(uuid.uuid4()),
        "idempotency_key": f"uad-idem-v1/{tenant_id}/{digest}",
        "source_id": SOURCE_A,
        "source_record_id": source_record_id,
        "observed_at": NOW.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "ingested_at": NOW.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "clock": {"origin": "collector", "quality": "synchronized", "skew_ms": 0},
        "collector_version": "1.0.0",
        "schema_version": "2.0.0",
        "consent": {"purpose": "passive_discovery", "consent_event_id": CONSENT_EVENT_A},
        "payload_schema": {"id": "uad.payload.boinc.host", "version": "1.0.0"},
        "raw_value": raw_value if raw_value is not None else {"label": "SynthCPU 9000", "ncpus": 8},
        "normalized_value": (
            normalized_value
            if normalized_value is not None
            else {"field_name": "cpu_model", "value": "SynthCPU 9000"}
        ),
        "catalog_id": catalog_id,
        "match_confidence": match_confidence,
    }
    if quality is not None:
        env["quality"] = quality
    return env


def test_nc01_compute_and_mutating_rejected() -> None:
    h = _build_e2e_harness()
    col_token = _issue_token(h["provider"], "collector-a")
    user_token = _issue_token(h["provider"], "user-a")

    # 1. BOINC F2 emulator rejects mutating RPC via socketpair
    boinc_emu = BoincLoopbackEmulator(password="synthetic-pass-placeholder")
    c_sock, s_sock = socket.socketpair()
    t = threading.Thread(target=boinc_emu.handle_connection, args=(s_sock,), daemon=True)
    t.start()
    transport = LoopbackBoincTransport(sock=c_sock)
    try:
        client = BOINC_RPC.BoincRpcClient(transport, host="127.0.0.1", port=31416)
        assert client.authorize(
            lambda nonce: hashlib.md5((nonce + "synthetic-pass-placeholder").encode()).hexdigest()
        )
        # Direct mutating RPC denied by emulator
        transport.send(b"<boinc_gui_rpc_request><set_run_mode/></boinc_gui_rpc_request>\x03")
        reply = transport.recv_frame()
        assert b"<unauthorized/>" in reply
        assert boinc_emu.mutating_rpc_count == 1
    finally:
        transport.close()
        t.join(timeout=2)

    # 2. FAH Bastet client refuses outbound commands
    fah_client = LoopbackFahBastetClient("ws://127.0.0.1:7396/api/websocket")
    with pytest.raises(Exception):
        fah_client.send_command({"cmd": "pause"})
    with pytest.raises(Exception):
        fah_client.send_text('{"cmd":"finish"}')

    # 3. Fleet REST transport refuses non-GET mutating requests
    fleet_emu = FleetLoopbackEmulator()
    fleet_transport = LoopbackFleetRestTransport(http_invoker=fleet_emu.as_http_invoker())
    with pytest.raises(TransportError) as exc_fleet:
        fleet_transport.request("POST", "https://127.0.0.1:8443/api/v1/fleet/hosts", {}, 2.0)
    assert exc_fleet.value.code == TransportErrorCode.INSECURE_CONFIGURATION

    # 4. API /v1/observations:batch rejects workload/compute control keys in payload
    bad_obs = _valid_v2_envelope(raw_value={"workload_started": True, "project_attach": "https://example.invalid"})
    batch_body = json.dumps(
        {"batch_version": "1.0.0", "batch_id": str(uuid.uuid4()), "observations": [bad_obs]}
    ).encode("utf-8")
    resp = h["api"].dispatch(
        "POST",
        "/v1/observations:batch",
        headers={
            "Authorization": f"Bearer {col_token}",
            "Content-Type": "application/json",
            "X-Request-Id": REQ_ID,
            "X-Tenant-Id": TENANT_A,
        },
        body=batch_body,
    )
    assert resp.status == 202
    assert resp.json()["receipt"]["counts"]["rejected"] == 1
    assert h["sink"].count() == 0

    # 5. Catalog write (POST) rejected with 403
    cat_post = h["api"].dispatch(
        "POST",
        "/api/v1/hardware/catalog",
        headers={"Authorization": f"Bearer {user_token}", "X-Request-Id": REQ_ID},
        body=b"{}",
    )
    assert cat_post.status == 403

    # 6. Bundled consent rejected
    bundled_resp = h["api"].dispatch(
        "POST",
        f"/api/v1/tenants/{TENANT_A}/consents",
        headers={
            "Authorization": f"Bearer {user_token}",
            "Content-Type": "application/json",
            "X-Request-Id": REQ_ID,
            "X-Tenant-Id": TENANT_A,
        },
        body=json.dumps({"purpose": "passive_discovery", "bundled": True}).encode("utf-8"),
    )
    assert bundled_resp.status in {400, 422}


def test_nc02_tenant_isolation_api_and_dashboard_bff() -> None:
    h = _build_e2e_harness()
    user_token = _issue_token(h["provider"], "user-a")
    col_token = _issue_token(h["provider"], "collector-a")

    # Cross-tenant API URL rejected
    r1 = h["api"].dispatch(
        "GET",
        f"/api/v1/tenants/{TENANT_B}/devices",
        headers={
            "Authorization": f"Bearer {user_token}",
            "X-Request-Id": REQ_ID,
            "X-Tenant-Id": TENANT_A,
        },
    )
    assert r1.status == 403
    assert r1.headers["Content-Type"] == PROBLEM_MEDIA_TYPE

    # Cross-tenant observation batch rejected before persisting
    cross_obs = _valid_v2_envelope(tenant_id=TENANT_B)
    r2 = h["api"].dispatch(
        "POST",
        "/v1/observations:batch",
        headers={
            "Authorization": f"Bearer {col_token}",
            "Content-Type": "application/json",
            "X-Request-Id": REQ_ID,
            "X-Tenant-Id": TENANT_A,
        },
        body=json.dumps(
            {"batch_version": "1.0.0", "batch_id": str(uuid.uuid4()), "observations": [cross_obs]}
        ).encode("utf-8"),
    )
    assert r2.status == 403
    assert h["sink"].count() == 0

    # Dashboard BFF: URL with tenant_id rejected + unauthorized tenant swap denied + no UUID in HTML
    r3 = h["bff"].dispatch("GET", f"/inventory?tenant_id={TENANT_A}")
    assert r3.status == 400
    r4 = h["bff"].dispatch("GET", "/inventory")
    assert r4.status == 200
    assert TENANT_A not in r4.text()
    cookie_header = r4.headers["Set-Cookie"].split(";", 1)[0]
    r5 = h["bff"].dispatch(
        "POST",
        "/bff/tenant",
        headers={"Cookie": cookie_header, "Content-Type": "application/json"},
        body=json.dumps({"tenant_id": TENANT_B}).encode("utf-8"),
    )
    assert r5.status == 403


def test_nc03_three_collection_boundary() -> None:
    h = _build_e2e_harness()
    user_token = _issue_token(h["provider"], "user-a")

    # Shared catalog rejects X-Tenant-Id header and ?tenant_id= query
    r_hdr = h["api"].dispatch(
        "GET",
        "/api/v1/hardware/catalog",
        headers={
            "Authorization": f"Bearer {user_token}",
            "X-Request-Id": REQ_ID,
            "X-Tenant-Id": TENANT_A,
        },
    )
    assert r_hdr.status == 403
    r_qry = h["api"].dispatch(
        "GET",
        f"/api/v1/software/catalog?tenant_id={TENANT_A}",
        headers={"Authorization": f"Bearer {user_token}", "X-Request-Id": REQ_ID},
    )
    assert r_qry.status == 403

    # Canonical normalizer projection never leaks unit identifiers
    obs = _valid_v2_envelope()
    norm = CANON_NORM.normalize_record(obs)
    assert norm["ok"] is True
    assert CANON_NORM.projection_leaks_unit_identity(norm["catalog_projection"]) == []

    # PluginRegistry blocks emission to non-user_data collections
    plugins_bundle = json.loads((ROOT / "tests/fixtures/planning/e03/plugins.json").read_text(encoding="utf-8"))
    reg = PluginRegistry()
    manifest = reg.register(plugins_bundle["valid_manifests"][0])
    with pytest.raises(Exception):
        reg.validate_emission(manifest.plugin_id, {}, target_collection="hardware_catalog")


def test_nc04_dedup_idempotency_and_conflict() -> None:
    h = _build_e2e_harness()
    col_token = _issue_token(h["provider"], "collector-a")
    headers = {
        "Authorization": f"Bearer {col_token}",
        "Content-Type": "application/json",
        "X-Request-Id": REQ_ID,
        "X-Tenant-Id": TENANT_A,
    }
    obs = _valid_v2_envelope(source_record_id="dedup-rec-1")

    def _send(rec: dict[str, Any]) -> dict[str, Any]:
        resp = h["api"].dispatch(
            "POST",
            "/v1/observations:batch",
            headers=headers,
            body=json.dumps(
                {"batch_version": "1.0.0", "batch_id": str(uuid.uuid4()), "observations": [rec]}
            ).encode("utf-8"),
        )
        assert resp.status == 202
        return resp.json()

    first = _send(obs)
    assert first["receipt"]["counts"]["accepted"] == 1
    assert h["sink"].count() == 1

    retry = _send(copy.deepcopy(obs))
    assert retry["receipt"]["counts"]["duplicate"] == 1
    assert h["sink"].count() == 1

    mutated = copy.deepcopy(obs)
    mutated["raw_value"] = {"label": "MutatedCPU", "ncpus": 16}
    conflict = _send(mutated)
    assert conflict["receipt"]["counts"]["conflict"] == 1
    assert h["sink"].count() == 1


def test_nc05_explicit_unknown_null_preserved() -> None:
    obs = _valid_v2_envelope(
        raw_value={"label": "UnverifiedProbe", "raw_text": "1,234.5"},
        normalized_value={
            "field_name": "cpu_clock_mhz",
            "value": None,
            "value_state": "unknown",
            "permission_state": "denied",
        },
        catalog_id=None,
        match_confidence=None,
        quality={"state": "unknown", "reasons": ["permission_denied"]},
    )
    norm = CANON_NORM.normalize_record(obs)
    assert norm["ok"] is True
    assert norm["observation"]["verification_state"] == "unknown"
    assert norm["observation"]["typed_value"]["value"] is None
    assert norm["observation"]["typed_value"]["value_type"] == "null"
    assert obs["catalog_id"] is None and obs["match_confidence"] is None

    # Locale-formatted numeric string is never silently coerced to float/int
    locale_obs = _valid_v2_envelope(
        normalized_value={
            "field_name": "cpu_clock_mhz",
            "value": "1,234.5",
            "value_state": "observed",
            "permission_state": "granted",
        }
    )
    locale_norm = CANON_NORM.normalize_record(locale_obs)
    assert locale_norm["observation"]["typed_value"]["numeric_interpretation"] is None
    assert locale_norm["observation"]["typed_value"]["unverified_reason"] == "locale_separator_unparsed"


def test_nc06_revoked_and_bad_auth_returns_401() -> None:
    h = _build_e2e_harness()

    # Missing Bearer
    r_missing = h["api"].dispatch(
        "GET", f"/api/v1/tenants/{TENANT_A}/devices", headers={"X-Request-Id": REQ_ID}
    )
    assert r_missing.status == 401

    # alg=none token rejected
    hdr_none = b64url_encode(json.dumps({"alg": "none", "typ": "JWT"}).encode("utf-8"))
    pl_none = b64url_encode(json.dumps({"sub": "user-a", "tenant_id": TENANT_A}).encode("utf-8"))
    r_none = h["api"].dispatch(
        "GET",
        f"/api/v1/tenants/{TENANT_A}/devices",
        headers={"Authorization": f"Bearer {hdr_none}.{pl_none}.sig", "X-Request-Id": REQ_ID},
    )
    assert r_none.status == 401

    # Expired token rejected
    expired_token = sign_jwt(
        {
            "iss": ISSUER,
            "aud": AUDIENCE,
            "iat": int(NOW.timestamp()) - 7200,
            "exp": int(NOW.timestamp()) - 3600,
            "principal_type": "interactive_user",
            "sub": "user-a",
            "session_id": "sess-user-a",
            "auth_method": "oidc_pkce",
            "tenant_id": TENANT_A,
            "scopes": ["tenant:read"],
        },
        private_key=h["es_priv"],
        kid="alpha-es-1",
    )
    r_exp = h["api"].dispatch(
        "GET",
        f"/api/v1/tenants/{TENANT_A}/devices",
        headers={"Authorization": f"Bearer {expired_token}", "X-Request-Id": REQ_ID},
    )
    assert r_exp.status == 401

    # Revoked credential even with freshly signed valid JWT rejected with 401
    revoked_token = _issue_token(h["provider"], "collector-revoked")
    r_rev = h["api"].dispatch(
        "POST",
        "/v1/observations:batch",
        headers={
            "Authorization": f"Bearer {revoked_token}",
            "Content-Type": "application/json",
            "X-Request-Id": REQ_ID,
            "X-Tenant-Id": TENANT_A,
        },
        body=b"{}",
    )
    assert r_rev.status == 401
    doc = validate_problem_document(r_rev.json())
    assert "credential_revoked" not in json.dumps(doc.to_dict())

    # Tampered Dashboard BFF session cookie -> 401
    r_bff = h["bff"].dispatch(
        "GET",
        "/inventory",
        headers={"Cookie": f"{SESSION_COOKIE_NAME}=forged-session.deadbeef"},
    )
    assert r_bff.status == 401


def test_nc07_policy_and_alpha_receipt_check() -> None:
    receipt = json.loads(ALPHA_RECEIPT_PATH.read_text(encoding="utf-8"))
    assert receipt["synthetic_only"] is True
    assert receipt["execution_controls"]["operational_approval_granted"] is False
    assert receipt["execution_controls"]["compute_opt_in"] is False

    eval_mod = _load_module("e20_wp04_alpha_eval_nc07", ALPHA_EVAL_PATH)
    res = eval_mod.evaluate_alpha_receipt(receipt)
    assert res["decision"] == "verified_no_operational_approval"
    assert receipt["overall_decision"] == "synthetic_restricted_alpha_checklist_verified_no_operational_approval"
    assert res["operational_approval_granted"] is False

    # Stale/revoked membership fails closed with 403 even with valid OIDC JWT
    h_stale = _build_e2e_harness(revoke_membership=True)
    user_token = _issue_token(h_stale["provider"], "user-a")
    r = h_stale["api"].dispatch(
        "GET",
        f"/api/v1/tenants/{TENANT_A}/devices",
        headers={
            "Authorization": f"Bearer {user_token}",
            "X-Request-Id": REQ_ID,
            "X-Tenant-Id": TENANT_A,
        },
    )
    assert r.status == 403


def test_nc08_oracle_free_404_and_cardinality_cap() -> None:
    h = _build_e2e_harness()
    user_token = _issue_token(h["provider"], "user-a")

    # Oracle-free 404 on unknown paths
    r1 = h["api"].dispatch(
        "GET",
        f"/api/v1/tenants/{TENANT_A}/nonexistent",
        headers={
            "Authorization": f"Bearer {user_token}",
            "X-Request-Id": REQ_ID,
            "X-Tenant-Id": TENANT_A,
        },
    )
    r2 = h["api"].dispatch(
        "GET",
        "/api/v1/unknown/path",
        headers={"Authorization": f"Bearer {user_token}", "X-Request-Id": REQ_ID},
    )
    assert r1.status == 404 and r2.status == 404
    assert r1.json()["code"] == "UAD_RESOURCE_NOT_FOUND"
    assert r2.json()["code"] == "UAD_RESOURCE_NOT_FOUND"
    assert r1.json()["details"] == {} and r2.json()["details"] == {}

    # Rate limit budget enforcement (429 + Retry-After)
    tight_limiter = BudgetLimiter(
        limits={"catalog_read": {"rate": 1.0, "burst": 1}, "ingestion": {"rate": 1.0, "burst": 1}}
    )
    h_lim = _build_e2e_harness(budget_limiter=tight_limiter)
    lim_token = _issue_token(h_lim["provider"], "user-a")
    ok_resp = h_lim["api"].dispatch(
        "GET",
        "/api/v1/hardware/catalog",
        headers={"Authorization": f"Bearer {lim_token}", "X-Request-Id": REQ_ID},
    )
    assert ok_resp.status == 200
    rl_resp = h_lim["api"].dispatch(
        "GET",
        "/api/v1/hardware/catalog",
        headers={"Authorization": f"Bearer {lim_token}", "X-Request-Id": REQ_ID},
    )
    assert rl_resp.status == 429
    assert "Retry-After" in rl_resp.headers

    # Cardinality cap <= 512 enforced
    at_cap = [
        {"name": "uad_ops_ingestion_outcomes_total", "labels": {"stage": f"s{i}"}}
        for i in range(512)
    ]
    assert validate_obs_telemetry_guard(at_cap, [])["series_count"] == 512
    over_cap = at_cap + [{"name": "uad_ops_ingestion_outcomes_total", "labels": {"stage": "s512"}}]
    with pytest.raises(ObservabilityGuardError):
        validate_obs_telemetry_guard(over_cap, [])


# ---------------------------------------------------------------------------
# 6. 4A Backup / Restore / Tombstone Drill safety & offline tests
# ---------------------------------------------------------------------------


class _FakeDrillAdapter:
    def __init__(self, *, target_table_count: int = 0, remaining_tombstoned: int = 0) -> None:
        self.target_table_count = target_table_count
        self.remaining_tombstoned = remaining_tombstoned
        self.source_tombstones: list[dict[str, Any]] = []
        self.target_tombstones: list[dict[str, Any]] = []
        self.applied_events: list[dict[str, Any]] = []
        self.restored_sql: str = ""

    def count_target_tables(self, target_db: str) -> int:
        return self.target_table_count

    def dump_source(self, source_db: str) -> str:
        return f"-- pg_dump --no-owner from {source_db}\nSELECT 1;\n"

    def write_tombstone(self, database: str, row: dict[str, Any]) -> None:
        self.source_tombstones.append(dict(row))

    def restore_target(self, target_db: str, dump_sql: str) -> None:
        self.restored_sql = dump_sql

    def apply_log_event(self, target_db: str, event: dict[str, Any]) -> None:
        self.applied_events.append(dict(event))

    def reconcile_tombstone(self, target_db: str, row: dict[str, Any]) -> int:
        self.target_tombstones.append(dict(row))
        return self.remaining_tombstoned

    def verify_restored_access_matrix(
        self, target_db: str, *, tenant_a: str, tenant_b: str
    ) -> dict[str, Any]:
        return {"rls_verified": True, "access_matrix_verified": True}


def test_4a_drill_safety_guards_and_tombstone_cutoff_reconciliation() -> None:
    tomb_id_1 = "55555555-5555-4555-8555-555555555551"
    tombstones = [
        {
            "tenant_id": TENANT_A,
            "record_class": "raw_data",
            "record_id": tomb_id_1,
            "payload_sha256": "a" * 64,
            "reason": "expired_ttl",
        }
    ]

    # Refuses production / non-prefixed target_db
    for bad_target in ("production", "postgres", "uad_dev", "uad_lab_src_123"):
        with pytest.raises(DrillSafetyError) as exc_tgt:
            run_4a_backup_restore_tombstone_drill(
                source_db="uad_lab_src_01",
                target_db=bad_target,
                operator="op-alice",
                independent_verifier="ver-bob",
                approved_recovery_cutoff_utc="2026-06-01T12:00:00Z",
                tombstone_records=tombstones,
                db_adapter=_FakeDrillAdapter(),
            )
        assert exc_tgt.value.code == "INVALID_RESTORE_TARGET"

    # Refuses self-verification
    with pytest.raises(DrillSafetyError) as exc_self:
        run_4a_backup_restore_tombstone_drill(
            source_db="uad_lab_src_01",
            target_db="uad_restore_test_01",
            operator="op-alice",
            independent_verifier="op-alice",
            approved_recovery_cutoff_utc="2026-06-01T12:00:00Z",
            tombstone_records=tombstones,
            db_adapter=_FakeDrillAdapter(),
        )
    assert exc_self.value.code == "SELF_VERIFICATION_REFUSED"

    # Refuses non-empty target_db
    with pytest.raises(DrillSafetyError) as exc_nonempty:
        run_4a_backup_restore_tombstone_drill(
            source_db="uad_lab_src_01",
            target_db="uad_restore_test_01",
            operator="op-alice",
            independent_verifier="ver-bob",
            approved_recovery_cutoff_utc="2026-06-01T12:00:00Z",
            tombstone_records=tombstones,
            db_adapter=_FakeDrillAdapter(target_table_count=3),
        )
    assert exc_nonempty.value.code == "NON_EMPTY_RESTORE_TARGET"

    # Refuses production key_ref
    with pytest.raises(DrillSafetyError) as exc_key:
        run_4a_backup_restore_tombstone_drill(
            source_db="uad_lab_src_01",
            target_db="uad_restore_test_01",
            operator="op-alice",
            independent_verifier="ver-bob",
            approved_recovery_cutoff_utc="2026-06-01T12:00:00Z",
            tombstone_records=tombstones,
            key_ref="kms://prod-keys/master",
            db_adapter=_FakeDrillAdapter(),
        )
    assert exc_key.value.code == "PRODUCTION_KEY_REF_REFUSED"

    # Refuses tombstone carrying raw payload
    with pytest.raises(DrillSafetyError) as exc_pl:
        run_4a_backup_restore_tombstone_drill(
            source_db="uad_lab_src_01",
            target_db="uad_restore_test_01",
            operator="op-alice",
            independent_verifier="ver-bob",
            approved_recovery_cutoff_utc="2026-06-01T12:00:00Z",
            tombstone_records=[{**tombstones[0], "raw_payload": {"secret": "leak"}}],
            db_adapter=_FakeDrillAdapter(),
        )
    assert exc_pl.value.code == "TOMBSTONE_PAYLOAD_LEAK"

    # Positive cutoff + tombstone blocking reconciliation
    adapter = _FakeDrillAdapter()
    events = [
        {"ts": "2026-06-01T11:55:00Z", "record_id": "66666666-6666-4666-8666-666666666661", "sql": "SELECT 1;"},
        {"ts": "2026-06-01T11:58:00Z", "record_id": tomb_id_1, "sql": "SELECT 2;"},
        {"ts": "2026-06-01T12:05:00Z", "record_id": "66666666-6666-4666-8666-666666666662", "sql": "SELECT 3;"},
    ]
    res = run_4a_backup_restore_tombstone_drill(
        source_db="uad_lab_src_01",
        target_db="uad_restore_test_01",
        operator="op-alice",
        independent_verifier="ver-bob",
        approved_recovery_cutoff_utc="2026-06-01T12:00:00Z",
        tombstone_records=tombstones,
        log_events=events,
        db_adapter=adapter,
    )
    assert res["status"] == "verified"
    assert res["deleted_data_reintroduced"] is False
    assert res["events_applied"] == 1
    assert res["events_blocked_by_tombstone"] == 1
    assert res["events_skipped_after_cutoff"] == 1
    assert res["rls_verified"] is True
    assert res["access_matrix_verified"] is True
    assert res["operational_approval_granted"] is False
    manifest_text = json.dumps(res["manifest"])
    assert "kms://synthetic-alpha/backup-key-01" in manifest_text
    assert res["manifest"]["verification"]["test_decrypt_verified"] is True

    # Negative: reintroduced deleted row fails closed
    with pytest.raises(DrillSafetyError) as exc_reintro:
        run_4a_backup_restore_tombstone_drill(
            source_db="uad_lab_src_01",
            target_db="uad_restore_test_01",
            operator="op-alice",
            independent_verifier="ver-bob",
            approved_recovery_cutoff_utc="2026-06-01T12:00:00Z",
            tombstone_records=tombstones,
            db_adapter=_FakeDrillAdapter(remaining_tombstoned=1),
        )
    assert exc_reintro.value.code == "TOMBSTONE_REINTRODUCED"
