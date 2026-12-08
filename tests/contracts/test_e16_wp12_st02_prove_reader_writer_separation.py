"""Offline stdlib-only contract verification suite for UAD-E16-WP12-T01-ST02 (#1238).

Verifies reader/writer separation, export projection redaction, audit-log
immutability, and audit sink failure / bounded-retry expectations across:
  - ``docs/security/audit.md`` (Section 4 role matrix, export projection, and
    sink failure expectations; Section 1-3 three-collection and schema invariants)
  - ``tests/fixtures/security/audit.json`` (synthetic fixture spec)
  - ``docs/security/e16_wp12_specify_security_audit_records_and_protected_acc.py``
    (``InMemoryAuditSink``, ``AuditEmitterWithRetry``, ``AuditPrincipal``,
    ``validate_audit_event``)
  - ``database/retention/retention_policy.py`` (``RetentionClass.AUDIT_LOGS``)

Package-specific invariants verified:
  1. Only ``audit_writer_service`` may append events; it cannot query, export,
     edit, or delete audit records.
  2. Ordinary tenant readers (``ordinary_tenant_member``), collectors
     (``collector_service``), catalog maintainers (``catalog_maintainer``), and
     unknown roles cannot append, query, export, edit, or delete audit logs.
  3. Restricted tenant readers (``tenant_audit_reader``) can query and export
     only their own tenant's records, and exports/queries strictly omit
     ``operator_metadata`` and every operator-only field at any depth.
  4. Restricted operator readers (``audit_operator_reader``) require
     ``opt_in_signed=True`` (fail closed with ``operator_opt_in_required``
     otherwise) and remain strictly read-only (no append, edit, or delete).
  5. Audit records are immutable (no edits or deletes by any role), stay inside
     ``user_data`` under ``retention_class="audit_logs"``, and preserve
     passive-discovery vs. compute-participation separation
     (``operational_approval_granted: false``, ``passive_discovery_only: true``).
  6. Sink outages fail closed immediately on critical security mutations and
     use bounded retry (``max_buffer_events=64``, ``max_retries=3``) for
     retryable events while preserving ``event_id`` and ``observed_at``.
  7. Unexercised live-runtime, unsupported, and unknown boundaries are
     reported explicitly without mutating receipts, fixtures, or docs.

Python 3.12+ standard library only (+ pytest runner), 100% offline, zero
network/DB/subprocess I/O, synthetic data only.
"""

from __future__ import annotations

import ast
import copy
from datetime import datetime, timedelta, timezone
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import sys
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing"

WORK_ITEM_ID = "UAD-E16-WP12-T01-ST02"
ISSUE_NUMBER = 1238
PARENT_WORK_ITEM_ID = "UAD-E16-WP12-T01"
PARENT_ISSUE_NUMBER = 1214
SIBLING_WORK_ITEM_ID = "UAD-E16-WP12-T01-ST01"
SIBLING_ISSUE_NUMBER = 1237
WP_ID = "UAD-E16-WP12"
WP_ISSUE_NUMBER = 1198

PARENT_T01_MODULE_PATH = (
    ROOT / "docs" / "security" / "e16_wp12_specify_security_audit_records_and_protected_acc.py"
)
PARENT_T01_TEST_PATH = (
    ROOT / "docs" / "security" / "test_e16_wp12_specify_security_audit_records_and_protected_acc.py"
)
SIBLING_ST01_TEST_PATH = (
    ROOT / "tests" / "contracts" / "test_e16_wp12_st01_define_audit_contract.py"
)
RETENTION_MODULE_PATH = ROOT / "database" / "retention" / "retention_policy.py"
FIXTURE_PATH = ROOT / "tests" / "fixtures" / "security" / "audit.json"
DOC_PATH = ROOT / "docs" / "security" / "audit.md"
PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E16-WP12-T01-ST02.md"

FORBIDDEN_RUNTIME_IMPORTS: frozenset[str] = frozenset(
    {
        "aiohttp",
        "asyncpg",
        "ftplib",
        "http",
        "httpx",
        "os",
        "psycopg",
        "psycopg2",
        "requests",
        "smtplib",
        "socket",
        "sqlalchemy",
        "sqlite3",
        "ssl",
        "subprocess",
        "urllib",
        "urllib3",
    }
)

ALLOWED_TEST_IMPORTS: frozenset[str] = frozenset(
    {
        "__future__",
        "ast",
        "copy",
        "datetime",
        "hashlib",
        "importlib",
        "json",
        "pathlib",
        "pytest",
        "re",
        "sys",
        "typing",
    }
)

SECRET_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"),
    re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}"),
    re.compile(r"sk[-_]live_[A-Za-z0-9]{10,}"),
    re.compile(r"rk[-_]live_[A-Za-z0-9]{10,}"),
    re.compile(r"AIza[0-9A-Za-z_-]{20,}"),
    re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),
)

UNEXERCISED_CAPABILITIES: tuple[dict[str, Any], ...] = (
    {
        "capability_id": "UNEXERCISED-LIVE-POSTGRES-AUDIT-RLS",
        "area": "live_postgresql_user_data_audit_logs_rls",
        "status": "not_run",
        "verified_offline": False,
        "operational_approval_granted": False,
        "evidence_ref": "docs/security/audit.md",
        "detail": (
            "Live PostgreSQL Row-Level Security (RLS) and GRANT/REVOKE DDL on "
            "user_data.audit_logs are not executed in offline stdlib tests; "
            "role separation is verified against InMemoryAuditSink."
        ),
    },
    {
        "capability_id": "UNEXERCISED-LIVE-DURABLE-AUDIT-SPOOL",
        "area": "live_external_audit_sink_and_durable_spool",
        "status": "not_run",
        "verified_offline": False,
        "operational_approval_granted": False,
        "evidence_ref": "docs/security/audit.md",
        "detail": (
            "Out-of-process audit sink transport, durable disk spooling, and "
            "wall-clock exponential backoff waits are not executed offline; "
            "retry and fail-closed logic is verified via AuditEmitterWithRetry."
        ),
    },
    {
        "capability_id": "UNEXERCISED-AUDIT-LOG-MUTATION-OR-CATALOG-STORAGE",
        "area": "audit_record_mutation_or_catalog_placement",
        "status": "not_supported",
        "verified_offline": False,
        "operational_approval_granted": False,
        "evidence_ref": "docs/security/audit.md",
        "detail": (
            "Editing or deleting stored audit records by any role and storing "
            "audit logs inside hardware_catalog or software_catalog are "
            "explicitly not_supported by contract."
        ),
    },
    {
        "capability_id": "UNEXERCISED-COMPUTE-PARTICIPATION-EXECUTION",
        "area": "compute_participation_without_explicit_opt_in",
        "status": "not_supported",
        "verified_offline": False,
        "operational_approval_granted": False,
        "evidence_ref": "docs/security/audit.md",
        "detail": (
            "Passive discovery remains separate from compute participation "
            "(operational_approval_granted=false, passive_discovery_only=true); "
            "audit checks never authorize or trigger compute workloads."
        ),
    },
    {
        "capability_id": "UNEXERCISED-LIVE-OUTAGE-AND-UNVERIFIED-CLAIMS",
        "area": "production_sink_outage_durations_and_unverified_source_claims",
        "status": "unknown",
        "verified_offline": False,
        "operational_approval_granted": False,
        "evidence_ref": "docs/security/audit.md",
        "detail": (
            "Production sink outage duration distributions and unverified source "
            "claims (unverified_claim=true) cannot be inferred offline and "
            "remain explicitly unknown."
        ),
    },
)


def _load_unique_module(unique_name: str, file_path: Path) -> Any:
    """Load a module via spec_from_file_location, registering sys.modules first."""
    existing = sys.modules.get(unique_name)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(unique_name, file_path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Unable to load module {unique_name!r} from {file_path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


PARENT_MOD = _load_unique_module("uad_e16_wp12_st02_parent_audit_mod", PARENT_T01_MODULE_PATH)
RETENTION_MOD = _load_unique_module("uad_e16_wp12_st02_retention_policy_mod", RETENTION_MODULE_PATH)

AuditEmitterWithRetry = PARENT_MOD.AuditEmitterWithRetry
AuditError = PARENT_MOD.AuditError
AuditErrorCode = PARENT_MOD.AuditErrorCode
AuditPrincipal = PARENT_MOD.AuditPrincipal
InMemoryAuditSink = PARENT_MOD.InMemoryAuditSink
parse_event_catalog_from_doc = PARENT_MOD.parse_event_catalog_from_doc
parse_role_permissions_from_doc = PARENT_MOD.parse_role_permissions_from_doc
validate_audit_event = PARENT_MOD.validate_audit_event

SPEC: dict[str, Any] = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
DOC_TEXT: str = DOC_PATH.read_text(encoding="utf-8")

PINNED_PATHS: tuple[Path, ...] = (
    DOC_PATH,
    FIXTURE_PATH,
    PARENT_T01_MODULE_PATH,
    PARENT_T01_TEST_PATH,
    SIBLING_ST01_TEST_PATH,
)
PINNED_SHA256_AT_LOAD: dict[Path, str] = {
    path: hashlib.sha256(path.read_bytes()).hexdigest() for path in PINNED_PATHS
}


def _top_level_imports(path: Path) -> set[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    imports: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                imports.add(alias.name.split(".", 1)[0])
        elif isinstance(node, ast.ImportFrom) and node.module is not None:
            imports.add(node.module.split(".", 1)[0])
    return imports


def _writer(actor_id: str = "writer-synth-st02-01") -> Any:
    return AuditPrincipal(role="audit_writer_service", actor_id=actor_id)


def _make_event(
    *,
    event_id: str = "a2000001-0000-4000-8000-000000000001",
    event_type: str = "auth.token_authenticated",
    operation_domain: str = "authentication",
    actor_category: str = "collector_service",
    actor_id: str = "collector-synth-st02-01",
    action: str = "auth.authenticate",
    tenant_id: str | None = None,
    scope_kind: str = "device",
    device_id: str | None = None,
    outcome: str = "allowed",
    observed_at: str = "2026-06-02T10:00:00Z",
    ingested_at: str = "2026-06-02T10:00:01Z",
    ingestion_status: str = "timely",
    correlation_id: str = "corr-synth-st02-001",
    metadata: dict[str, Any] | None = None,
    operator_metadata: dict[str, Any] | None = None,
) -> dict[str, Any]:
    resolved_tenant = tenant_id if tenant_id is not None else SPEC["tenants"]["alpha"]
    resolved_device = (
        device_id
        if scope_kind != "device"
        else (device_id if device_id is not None else SPEC["devices"]["alpha_device_1"])
    )
    return {
        "event_id": event_id,
        "schema_version": SPEC["schema_version"],
        "retention_class": SPEC["retention_class"],
        "event_type": event_type,
        "operation_domain": operation_domain,
        "actor_category": actor_category,
        "actor_id": actor_id,
        "action": action,
        "tenant_scope": {
            "tenant_id": resolved_tenant,
            "scope_kind": scope_kind,
            "device_id": resolved_device,
        },
        "outcome": outcome,
        "observed_at": observed_at,
        "ingested_at": ingested_at,
        "ingestion_status": ingestion_status,
        "correlation_id": correlation_id,
        "source_collection": "user_data",
        "metadata": (
            copy.deepcopy(metadata)
            if metadata is not None
            else {"auth_method": "mtls_device_token", "key_id": "kid-synth-st02-v1"}
        ),
        "operator_metadata": (
            copy.deepcopy(operator_metadata)
            if operator_metadata is not None
            else {
                "internal_audit_reason": "synthetic_operator_note",
                "sink_retry_count": 0,
                "source_ip_hash": "digest-synth-ip-st02-001",
                "policy_rule_id": "rule-synth-st02-01",
                "node_region": "synthetic-east",
            }
        ),
    }


def build_st02_verification_report() -> dict[str, Any]:
    """Assemble an in-memory ST02 verification summary without mutating files."""
    return {
        "work_item": WORK_ITEM_ID,
        "issue": ISSUE_NUMBER,
        "parent_issue": PARENT_ISSUE_NUMBER,
        "sibling_issue": SIBLING_ISSUE_NUMBER,
        "offline_only": True,
        "synthetic_only": True,
        "operational_approval_granted": False,
        "passive_discovery_only": True,
        "receipts_or_docs_mutated": False,
        "exercised_invariants": [
            "only_audit_writer_service_can_append_events",
            "ordinary_tenant_members_collectors_and_catalog_maintainers_denied_all_audit_access",
            "audit_logs_immutable_against_edit_and_delete_for_every_role",
            "tenant_audit_reader_scoped_to_own_tenant_and_omits_all_operator_fields",
            "audit_operator_reader_requires_signed_opt_in_and_stays_read_only",
            "critical_security_mutations_fail_closed_when_sink_unavailable",
            "retryable_events_bound_buffer_and_retries_preserving_event_id_and_observed_at",
            "three_collection_user_data_and_audit_logs_retention_class_enforced",
        ],
        "unexercised_capabilities": [dict(item) for item in UNEXERCISED_CAPABILITIES],
    }


# ----------------------------------------------------------- layout & hygiene


def test_offline_stdlib_hygiene_and_zero_pinned_mutations() -> None:
    for path in (*PINNED_PATHS, RETENTION_MODULE_PATH, PROMPT_PATH):
        assert path.is_file(), f"missing expected file: {path}"

    for rel_dir in ("tests/contracts", "docs", "schemas", "collectors", "apps", "tests/integration"):
        assert not (ROOT / rel_dir / "__init__.py").exists(), f"forbidden __init__.py in {rel_dir}"
    assert not (ROOT / "db").exists()

    packages_dir = ROOT / "packages"
    for py_path in packages_dir.rglob("*.py"):
        rel_parts = py_path.relative_to(packages_dir).parts[:-1]
        assert not any("-" in part for part in rel_parts), py_path

    self_imports = _top_level_imports(Path(__file__).resolve())
    assert self_imports <= ALLOWED_TEST_IMPORTS
    assert self_imports.isdisjoint(FORBIDDEN_RUNTIME_IMPORTS)

    parent_imports = _top_level_imports(PARENT_T01_MODULE_PATH)
    assert parent_imports.isdisjoint(FORBIDDEN_RUNTIME_IMPORTS)

    assert SPEC["synthetic_only"] is True
    assert SPEC["contains_real_pii_or_serials"] is False
    assert WORK_ITEM_ID in SPEC["issue_refs"]

    for path in (FIXTURE_PATH, DOC_PATH, Path(__file__).resolve()):
        text = path.read_text(encoding="utf-8")
        for pattern in SECRET_PATTERNS:
            assert not pattern.search(text), f"{path.name} matched secret pattern {pattern.pattern}"

    for path, digest in PINNED_SHA256_AT_LOAD.items():
        assert hashlib.sha256(path.read_bytes()).hexdigest() == digest


# ----------------------------------------------------------- doc-sync & contract parity


def test_doc_sync_st02_role_matrix_export_rules_and_failure_expectations() -> None:
    assert WORK_ITEM_ID in DOC_TEXT
    assert f"#{ISSUE_NUMBER}" in DOC_TEXT
    assert "Ordinary tenant readers (`ordinary_tenant_member`)" in DOC_TEXT
    assert "Exports produced for `tenant_audit_reader` strictly omit `operator_metadata`" in DOC_TEXT
    assert "tenant_mismatch" in DOC_TEXT
    assert "audit_sink_unavailable" in DOC_TEXT
    assert "audit_sink_buffer_exhausted" in DOC_TEXT

    parsed_roles = parse_role_permissions_from_doc(DOC_TEXT)
    assert parsed_roles == SPEC["role_permissions"]

    parsed_catalog = parse_event_catalog_from_doc(DOC_TEXT)
    assert parsed_catalog == SPEC["event_catalog"]

    roles_by_name = {row["role"]: row for row in parsed_roles}
    assert set(roles_by_name) == {
        "audit_writer_service",
        "tenant_audit_reader",
        "ordinary_tenant_member",
        "audit_operator_reader",
        "collector_service",
        "catalog_maintainer",
    }

    # Exact reader/writer separation properties in documented role matrix.
    writer_row = roles_by_name["audit_writer_service"]
    assert writer_row["append"] is True
    assert writer_row["query_tenant"] is False
    assert writer_row["query_all_tenants"] is False
    assert writer_row["export"] is False
    assert writer_row["edit_or_delete"] is False
    assert writer_row["view_operator_fields"] is False

    tenant_reader_row = roles_by_name["tenant_audit_reader"]
    assert tenant_reader_row["append"] is False
    assert tenant_reader_row["query_tenant"] is True
    assert tenant_reader_row["query_all_tenants"] is False
    assert tenant_reader_row["export"] is True
    assert tenant_reader_row["edit_or_delete"] is False
    assert tenant_reader_row["view_operator_fields"] is False

    operator_row = roles_by_name["audit_operator_reader"]
    assert operator_row["append"] is False
    assert operator_row["query_tenant"] is True
    assert operator_row["query_all_tenants"] is True
    assert operator_row["export"] is True
    assert operator_row["edit_or_delete"] is False
    assert operator_row["view_operator_fields"] is True

    for blocked_role in ("ordinary_tenant_member", "collector_service", "catalog_maintainer"):
        row = roles_by_name[blocked_role]
        assert row["append"] is False
        assert row["query_tenant"] is False
        assert row["query_all_tenants"] is False
        assert row["export"] is False
        assert row["edit_or_delete"] is False
        assert row["view_operator_fields"] is False

    # Every documented event type routes strictly through audit_writer_service and restricted readers.
    for entry in parsed_catalog:
        assert entry["writer_role"] == "audit_writer_service"
        assert entry["restricted_readers"] == ["tenant_audit_reader", "audit_operator_reader"]


# ----------------------------------------------------------- reader/writer separation


def test_only_audit_writer_service_can_append_and_writer_cannot_read_or_export() -> None:
    sink = InMemoryAuditSink(SPEC)
    writer = _writer()
    alpha = SPEC["tenants"]["alpha"]

    ev = _make_event(event_id="a2000001-0000-4000-8000-000000000010", tenant_id=alpha)
    res = sink.append(writer, ev)
    assert res.status == "appended"
    assert res.stored_count == 1

    # Writer is write-only: cannot query, export, edit, or delete.
    with pytest.raises(AuditError) as exc_q:
        sink.query(writer)
    assert exc_q.value.code == AuditErrorCode.UNAUTHORIZED_ROLE

    with pytest.raises(AuditError) as exc_e:
        sink.export_events(writer)
    assert exc_e.value.code == AuditErrorCode.UNAUTHORIZED_ROLE

    with pytest.raises(AuditError) as exc_edit:
        sink.edit_event(writer, ev["event_id"], {"outcome": "denied"})
    assert exc_edit.value.code == AuditErrorCode.AUDIT_LOGS_IMMUTABLE

    with pytest.raises(AuditError) as exc_del:
        sink.delete_event(writer, ev["event_id"])
    assert exc_del.value.code == AuditErrorCode.AUDIT_LOGS_IMMUTABLE

    # No non-writer role (including restricted readers and unknown roles) may append.
    non_writer_principals = [
        AuditPrincipal(role="tenant_audit_reader", actor_id="r-alpha", tenant_id=alpha),
        AuditPrincipal(role="ordinary_tenant_member", actor_id="m-alpha", tenant_id=alpha),
        AuditPrincipal(role="audit_operator_reader", actor_id="op-signed", opt_in_signed=True),
        AuditPrincipal(role="audit_operator_reader", actor_id="op-unsigned", opt_in_signed=False),
        AuditPrincipal(role="collector_service", actor_id="collector-01", tenant_id=alpha),
        AuditPrincipal(role="catalog_maintainer", actor_id="catalog-01"),
        AuditPrincipal(role="superuser", actor_id="spoof-01", tenant_id=alpha),
        AuditPrincipal(role="", actor_id="empty-role-01", tenant_id=alpha),
    ]
    for idx, principal in enumerate(non_writer_principals, start=20):
        candidate = _make_event(
            event_id=f"a2000001-0000-4000-8000-{idx:012d}",
            tenant_id=alpha,
        )
        with pytest.raises(AuditError) as exc_append:
            sink.append(principal, candidate)
        assert exc_append.value.code == AuditErrorCode.UNAUTHORIZED_ROLE
    assert sink.total_events == 1


@pytest.mark.parametrize(
    "blocked_principal",
    [
        AuditPrincipal(
            role="ordinary_tenant_member",
            actor_id="member-alpha-01",
            tenant_id="11111111-1111-4111-8111-111111111111",
        ),
        AuditPrincipal(
            role="collector_service",
            actor_id="collector-alpha-01",
            tenant_id="11111111-1111-4111-8111-111111111111",
        ),
        AuditPrincipal(role="catalog_maintainer", actor_id="catalog-maintainer-01"),
        AuditPrincipal(
            role="tenant_admin",
            actor_id="unlisted-role-01",
            tenant_id="11111111-1111-4111-8111-111111111111",
        ),
        AuditPrincipal(
            role="unknown_service_role",
            actor_id="unknown-01",
            tenant_id="11111111-1111-4111-8111-111111111111",
        ),
    ],
    ids=[
        "ordinary_tenant_member",
        "collector_service",
        "catalog_maintainer",
        "unlisted_tenant_admin_role",
        "unknown_service_role",
    ],
)
def test_ordinary_tenant_readers_collectors_and_maintainers_cannot_read_export_or_mutate(
    blocked_principal: Any,
) -> None:
    sink = InMemoryAuditSink(SPEC)
    writer = _writer()
    ev = _make_event(event_id="a2000001-0000-4000-8000-000000000030")
    sink.append(writer, ev)

    with pytest.raises(AuditError) as exc_q:
        sink.query(blocked_principal)
    assert exc_q.value.code == AuditErrorCode.UNAUTHORIZED_ROLE

    with pytest.raises(AuditError) as exc_e:
        sink.export_events(blocked_principal)
    assert exc_e.value.code == AuditErrorCode.UNAUTHORIZED_ROLE

    if blocked_principal.role in {row["role"] for row in SPEC["role_permissions"]}:
        expected_mut_code = AuditErrorCode.AUDIT_LOGS_IMMUTABLE
    else:
        expected_mut_code = AuditErrorCode.UNAUTHORIZED_ROLE

    with pytest.raises(AuditError) as exc_edit:
        sink.edit_event(blocked_principal, ev["event_id"], {"outcome": "denied"})
    assert exc_edit.value.code == expected_mut_code

    with pytest.raises(AuditError) as exc_del:
        sink.delete_event(blocked_principal, ev["event_id"])
    assert exc_del.value.code == expected_mut_code

    assert sink.total_events == 1


def test_all_documented_roles_cannot_edit_or_delete_and_stored_records_stay_immutable() -> None:
    sink = InMemoryAuditSink(SPEC)
    writer = _writer()
    alpha = SPEC["tenants"]["alpha"]

    ev = _make_event(event_id="a2000001-0000-4000-8000-000000000040", tenant_id=alpha)
    mutable_copy = copy.deepcopy(ev)
    sink.append(writer, mutable_copy)
    # Mutating caller's dict after append must not affect stored record.
    mutable_copy["outcome"] = "denied"
    mutable_copy["metadata"]["tamper"] = "post_append"

    principals = [
        _writer(),
        AuditPrincipal(role="tenant_audit_reader", actor_id="r-alpha", tenant_id=alpha),
        AuditPrincipal(role="ordinary_tenant_member", actor_id="m-alpha", tenant_id=alpha),
        AuditPrincipal(role="audit_operator_reader", actor_id="op-01", opt_in_signed=True),
        AuditPrincipal(role="collector_service", actor_id="c-alpha", tenant_id=alpha),
        AuditPrincipal(role="catalog_maintainer", actor_id="cm-01"),
    ]
    for principal in principals:
        with pytest.raises(AuditError) as exc_edit:
            sink.edit_event(principal, ev["event_id"], {"outcome": "denied"})
        assert exc_edit.value.code == AuditErrorCode.AUDIT_LOGS_IMMUTABLE

        with pytest.raises(AuditError) as exc_del:
            sink.delete_event(principal, ev["event_id"])
        assert exc_del.value.code == AuditErrorCode.AUDIT_LOGS_IMMUTABLE

    # Mutating dicts returned from query/export must not mutate stored state.
    op = AuditPrincipal(role="audit_operator_reader", actor_id="op-01", opt_in_signed=True)
    queried = sink.query(op)
    assert len(queried) == 1
    queried[0]["outcome"] = "error"
    queried[0]["operator_metadata"]["internal_audit_reason"] = "tampered"

    re_queried = sink.query(op)
    assert re_queried[0]["outcome"] == "allowed"
    assert re_queried[0]["operator_metadata"]["internal_audit_reason"] == "synthetic_operator_note"
    assert "tamper" not in re_queried[0]["metadata"]


# ----------------------------------------------------------- tenant scope & operator opt-in


def test_tenant_reader_isolation_missing_malformed_and_cross_tenant_denied() -> None:
    sink = InMemoryAuditSink(SPEC)
    writer = _writer()
    alpha = SPEC["tenants"]["alpha"]
    beta = SPEC["tenants"]["beta"]

    ev_alpha = _make_event(
        event_id="a2000001-0000-4000-8000-000000000051",
        tenant_id=alpha,
        correlation_id="shared-corr-synth-01",
        metadata={"auth_method": "mtls_device_token", "shared_ref": "src-0001"},
    )
    ev_beta = _make_event(
        event_id="a2000001-0000-4000-8000-000000000052",
        tenant_id=beta,
        device_id=SPEC["devices"]["beta_device_1"],
        correlation_id="shared-corr-synth-01",
        metadata={"auth_method": "mtls_device_token", "shared_ref": "src-0001"},
    )
    sink.append(writer, ev_alpha)
    sink.append(writer, ev_beta)

    alpha_reader = AuditPrincipal(role="tenant_audit_reader", actor_id="r-alpha", tenant_id=alpha)
    beta_reader = AuditPrincipal(role="tenant_audit_reader", actor_id="r-beta", tenant_id=beta)

    alpha_rows = sink.query(alpha_reader)
    assert [row["event_id"] for row in alpha_rows] == [ev_alpha["event_id"]]
    beta_rows = sink.query(beta_reader, tenant_id=beta)
    assert [row["event_id"] for row in beta_rows] == [ev_beta["event_id"]]

    # Cross-tenant query/export denied fail closed.
    for fn_name in ("query", "export_events"):
        with pytest.raises(AuditError) as exc_xt:
            getattr(sink, fn_name)(alpha_reader, tenant_id=beta)
        assert exc_xt.value.code == AuditErrorCode.TENANT_MISMATCH

    # Missing or non-UUID tenant_id on tenant_audit_reader denied fail closed.
    for bad_tid in (None, "", "not-a-uuid", "alpha"):
        bad_reader = AuditPrincipal(
            role="tenant_audit_reader", actor_id="r-bad", tenant_id=bad_tid
        )
        with pytest.raises(AuditError) as exc_bad_q:
            sink.query(bad_reader)
        assert exc_bad_q.value.code == AuditErrorCode.TENANT_MISMATCH
        with pytest.raises(AuditError) as exc_bad_e:
            sink.export_events(bad_reader)
        assert exc_bad_e.value.code == AuditErrorCode.TENANT_MISMATCH


def test_operator_reader_requires_signed_opt_in_and_can_filter_or_read_all_tenants() -> None:
    sink = InMemoryAuditSink(SPEC)
    writer = _writer()
    for ev in SPEC["sample_events"]:
        sink.append(writer, ev)

    unsigned_op = AuditPrincipal(
        role="audit_operator_reader", actor_id="op-unsigned", opt_in_signed=False
    )
    with pytest.raises(AuditError) as exc_q:
        sink.query(unsigned_op)
    assert exc_q.value.code == AuditErrorCode.OPERATOR_OPT_IN_REQUIRED
    with pytest.raises(AuditError) as exc_e:
        sink.export_events(unsigned_op)
    assert exc_e.value.code == AuditErrorCode.OPERATOR_OPT_IN_REQUIRED

    signed_op = AuditPrincipal(
        role="audit_operator_reader", actor_id="op-signed", opt_in_signed=True
    )
    all_rows = sink.query(signed_op)
    assert len(all_rows) == len(SPEC["sample_events"])
    assert {row["tenant_scope"]["tenant_id"] for row in all_rows} == {
        SPEC["tenants"]["alpha"],
        SPEC["tenants"]["beta"],
    }
    assert all("operator_metadata" in row for row in all_rows)

    beta_only = sink.export_events(signed_op, tenant_id=SPEC["tenants"]["beta"])
    assert beta_only["includes_operator_fields"] is True
    assert beta_only["tenant_id"] == SPEC["tenants"]["beta"]
    assert beta_only["count"] == 1
    assert beta_only["events"][0]["outcome"] == "denied"
    assert "operator_metadata" in beta_only["events"][0]


# ----------------------------------------------------------- export projection rule


def test_tenant_query_and_export_omit_all_operator_only_fields_at_any_nesting_depth() -> None:
    sink = InMemoryAuditSink(SPEC)
    writer = _writer()
    alpha = SPEC["tenants"]["alpha"]

    deep_operator_event = _make_event(
        event_id="a2000001-0000-4000-8000-000000000060",
        tenant_id=alpha,
        event_type="auth.authentication_denied",
        outcome="denied",
        metadata={"denial_reason": "credential_revoked", "key_id": "kid-synth-revoked"},
        operator_metadata={
            "internal_audit_reason": "deep_reason",
            "sink_retry_count": 2,
            "source_ip_hash": "digest-synth-deep",
            "policy_rule_id": "rule-deep-01",
            "node_region": "synthetic-west",
            "nested_diagnostics": [
                {
                    "internal_audit_reason": "nested_list_reason",
                    "node_region": "synthetic-eu",
                    "nested_map": {"policy_rule_id": "rule-nested-02"},
                }
            ],
        },
    )
    sink.append(writer, deep_operator_event)

    alpha_reader = AuditPrincipal(role="tenant_audit_reader", actor_id="r-alpha", tenant_id=alpha)

    queried = sink.query(alpha_reader)
    assert len(queried) == 1
    assert queried[0]["outcome"] == "denied"
    assert queried[0]["metadata"]["denial_reason"] == "credential_revoked"
    assert "operator_metadata" not in queried[0]

    exported = sink.export_events(alpha_reader)
    assert exported["schema_version"] == "1.0.0"
    assert exported["retention_class"] == "audit_logs"
    assert exported["exported_by_role"] == "tenant_audit_reader"
    assert exported["tenant_id"] == alpha
    assert exported["includes_operator_fields"] is False
    assert exported["count"] == 1

    # Export digest matches canonical JSON of the redacted events list.
    canonical_events = json.dumps(exported["events"], sort_keys=True, separators=(",", ":"))
    expected_sha = hashlib.sha256(canonical_events.encode("utf-8")).hexdigest()
    assert exported["export_sha256"] == expected_sha

    for serialized in (json.dumps(queried), json.dumps(exported["events"])):
        for op_field in SPEC["operator_only_fields"]:
            assert op_field not in serialized, f"leaked operator field {op_field!r}"

    # Verify the operator reader still observes the full operator_metadata.
    op = AuditPrincipal(role="audit_operator_reader", actor_id="op-01", opt_in_signed=True)
    op_export = sink.export_events(op, tenant_id=alpha)
    assert op_export["includes_operator_fields"] is True
    assert op_export["events"][0]["operator_metadata"]["nested_diagnostics"][0]["node_region"] == "synthetic-eu"


@pytest.mark.parametrize("op_field", SPEC["operator_only_fields"])
def test_operator_only_fields_rejected_when_nested_in_tenant_metadata(op_field: str) -> None:
    ev = _make_event(
        event_id="a2000001-0000-4000-8000-000000000061",
        metadata={"auth_method": "mtls_device_token", "nested": [{"inner": {op_field: "leak"}}]},
    )
    with pytest.raises(AuditError) as exc_info:
        validate_audit_event(ev, SPEC)
    assert exc_info.value.code == AuditErrorCode.FORBIDDEN_PAYLOAD_FIELD


def test_tenant_export_preserves_denied_attempts_and_deterministic_ordering() -> None:
    sink = InMemoryAuditSink(SPEC)
    writer = _writer()
    for ev in reversed(SPEC["sample_events"]):
        sink.append(writer, ev)

    alpha = SPEC["tenants"]["alpha"]
    alpha_reader = AuditPrincipal(role="tenant_audit_reader", actor_id="r-alpha", tenant_id=alpha)

    denied_export = sink.export_events(alpha_reader, outcome="denied")
    assert denied_export["count"] == 1
    assert denied_export["events"][0]["event_type"] == "auth.authentication_denied"
    assert denied_export["events"][0]["metadata"]["denial_reason"] == "credential_revoked"
    assert "operator_metadata" not in denied_export["events"][0]

    full_export = sink.export_events(alpha_reader)
    keys = [(e["observed_at"], e["ingested_at"], e["event_id"]) for e in full_export["events"]]
    assert keys == sorted(keys)


# ----------------------------------------------------------- sink failure expectations


@pytest.mark.parametrize("critical_event_type", SPEC["sink_failure_modes"]["fail_closed_operations"])
def test_fail_closed_critical_operations_abort_without_buffering_on_sink_outage(
    critical_event_type: str,
) -> None:
    catalog_entry = next(
        row for row in SPEC["event_catalog"] if row["event_type"] == critical_event_type
    )
    sink = InMemoryAuditSink(SPEC)
    emitter = AuditEmitterWithRetry(sink=sink, writer=_writer(), spec=SPEC)
    sink.sink_unavailable = True

    ev = _make_event(
        event_id="a2000001-0000-4000-8000-000000000070",
        event_type=critical_event_type,
        operation_domain=catalog_entry["operation_domain"],
        actor_category=catalog_entry["allowed_actor_categories"][0],
        action=catalog_entry["action"],
        scope_kind="tenant",
        outcome=catalog_entry["supported_outcomes"][0],
        metadata={"synthetic_operation": critical_event_type},
    )
    with pytest.raises(AuditError) as exc_info:
        emitter.emit(ev)
    assert exc_info.value.code == AuditErrorCode.SINK_UNAVAILABLE
    assert len(emitter.pending_buffer) == 0
    assert sink.total_events == 0


def test_retryable_event_outage_recovery_timely_vs_delayed_and_operator_only_retry_count() -> None:
    sink = InMemoryAuditSink(SPEC)
    emitter = AuditEmitterWithRetry(sink=sink, writer=_writer(), spec=SPEC)
    alpha = SPEC["tenants"]["alpha"]
    sink.sink_unavailable = True

    ev_timely_recovery = _make_event(
        event_id="a2000001-0000-4000-8000-000000000081",
        tenant_id=alpha,
        observed_at="2026-06-02T11:00:00Z",
        ingested_at="2026-06-02T11:00:01Z",
        ingestion_status="timely",
    )
    ev_delayed_recovery = _make_event(
        event_id="a2000001-0000-4000-8000-000000000082",
        tenant_id=alpha,
        observed_at="2026-06-02T10:58:00Z",
        ingested_at="2026-06-02T10:58:01Z",
        ingestion_status="timely",
    )
    assert emitter.emit(ev_timely_recovery) == "buffered_for_retry"
    assert emitter.emit(ev_delayed_recovery) == "buffered_for_retry"
    assert len(emitter.pending_buffer) == 2
    assert sink.total_events == 0

    # Recovery at 11:01:00Z -> ev_timely_recovery lag == 60s (timely), ev_delayed_recovery lag == 180s (delayed).
    sink.sink_unavailable = False
    flushed = emitter.flush_retries("2026-06-02T11:01:00Z")
    assert len(flushed) == 2
    assert len(emitter.pending_buffer) == 0
    assert sink.total_events == 2

    by_id = {res.event_id: res for res in flushed}
    assert by_id[ev_timely_recovery["event_id"]].ingestion_status == "timely"
    assert by_id[ev_delayed_recovery["event_id"]].ingestion_status == "delayed"

    op = AuditPrincipal(role="audit_operator_reader", actor_id="op-01", opt_in_signed=True)
    op_rows = {row["event_id"]: row for row in sink.query(op)}
    assert op_rows[ev_delayed_recovery["event_id"]]["observed_at"] == "2026-06-02T10:58:00Z"
    assert op_rows[ev_delayed_recovery["event_id"]]["ingested_at"] == "2026-06-02T11:01:00Z"
    assert op_rows[ev_delayed_recovery["event_id"]]["operator_metadata"]["sink_retry_count"] == 1

    # Tenant reader sees delayed status and preserved timestamps, never sink_retry_count.
    tenant_reader = AuditPrincipal(role="tenant_audit_reader", actor_id="r-alpha", tenant_id=alpha)
    tenant_export = sink.export_events(tenant_reader)
    assert tenant_export["count"] == 2
    assert "sink_retry_count" not in json.dumps(tenant_export["events"])


def test_invalid_or_secret_event_never_buffers_during_sink_outage() -> None:
    sink = InMemoryAuditSink(SPEC)
    emitter = AuditEmitterWithRetry(sink=sink, writer=_writer(), spec=SPEC)
    sink.sink_unavailable = True

    bad_ev = _make_event(
        event_id="a2000001-0000-4000-8000-000000000083",
        metadata={"password": "synthetic-placeholder-value"},
    )
    with pytest.raises(AuditError) as exc_info:
        emitter.emit(bad_ev)
    assert exc_info.value.code == AuditErrorCode.FORBIDDEN_PAYLOAD_FIELD
    assert len(emitter.pending_buffer) == 0

    sanitized = exc_info.value.to_sanitized_dict()
    assert sanitized["details"] == {}
    assert "synthetic-placeholder-value" not in sanitized["message"]


def test_bounded_retry_limit_and_buffer_cap_fail_closed_without_leaking_payloads() -> None:
    policy = SPEC["sink_failure_modes"]["bounded_retry_policy"]
    max_retries = int(policy["max_retries"])
    max_buffer = int(policy["max_buffer_events"])
    assert max_retries == 3
    assert max_buffer == 64

    # 1. Retry exhaustion fails closed with audit_sink_buffer_exhausted.
    sink = InMemoryAuditSink(SPEC)
    emitter = AuditEmitterWithRetry(sink=sink, writer=_writer(), spec=SPEC)
    sink.sink_unavailable = True

    ev = _make_event(
        event_id="a2000001-0000-4000-8000-000000000090",
        observed_at="2026-06-02T12:00:00Z",
        ingested_at="2026-06-02T12:00:01Z",
    )
    assert emitter.emit(ev) == "buffered_for_retry"
    for attempt_idx in range(1, max_retries):
        assert emitter.flush_retries(f"2026-06-02T12:0{attempt_idx}:10Z") == []
    with pytest.raises(AuditError) as exc_exhaust:
        emitter.flush_retries("2026-06-02T12:05:00Z")
    assert exc_exhaust.value.code == AuditErrorCode.BUFFER_EXHAUSTED
    assert exc_exhaust.value.to_sanitized_dict()["details"] == {}

    # 2. Buffer capacity exhaustion at max_buffer_events == 64 fails closed on 65th event.
    sink2 = InMemoryAuditSink(SPEC)
    emitter2 = AuditEmitterWithRetry(sink=sink2, writer=_writer(), spec=SPEC)
    sink2.sink_unavailable = True

    for idx in range(max_buffer):
        item = _make_event(event_id=f"a3000001-0000-4000-8000-{idx:012d}")
        assert emitter2.emit(item) == "buffered_for_retry"
    assert len(emitter2.pending_buffer) == max_buffer

    overflow = _make_event(
        event_id=f"a3000001-0000-4000-8000-{max_buffer:012d}",
        metadata={"auth_method": "synthetic-overflow-marker"},
    )
    with pytest.raises(AuditError) as exc_cap:
        emitter2.emit(overflow)
    assert exc_cap.value.code == AuditErrorCode.BUFFER_EXHAUSTED
    assert "synthetic-overflow-marker" not in str(exc_cap.value)
    assert len(emitter2.pending_buffer) == max_buffer


# ----------------------------------------------------------- architectural & unexercised invariants


def test_three_collection_retention_and_passive_vs_compute_invariants() -> None:
    # RetentionClass.AUDIT_LOGS stays isolated from consent-scoped deletion and tombstones.
    assert RETENTION_MOD.RetentionClass.AUDIT_LOGS.value == SPEC["retention_class"]
    assert RETENTION_MOD.RetentionClass.AUDIT_LOGS not in RETENTION_MOD.CONSENT_SCOPED
    assert RETENTION_MOD.RetentionClass.AUDIT_LOGS not in RETENTION_MOD.TOMBSTONED

    start = datetime(2026, 6, 1, 0, 0, tzinfo=timezone.utc)
    clock = RETENTION_MOD.VirtualClock(start)
    engine = RETENTION_MOD.RetentionEngine(clock=clock)
    alpha = SPEC["tenants"]["alpha"]
    engine.set_policy(
        RETENTION_MOD.TenantPolicy(
            tenant_id=alpha,
            ttl={
                RETENTION_MOD.RetentionClass.RAW_DATA: timedelta(days=30),
                RETENTION_MOD.RetentionClass.PROJECTED_HISTORY: timedelta(days=90),
                RETENTION_MOD.RetentionClass.AUDIT_LOGS: timedelta(days=365),
                RETENTION_MOD.RetentionClass.PLATFORM_BACKUPS: timedelta(days=30),
            },
        )
    )
    engine.add(
        RETENTION_MOD.Record(
            record_id="a4000001-0000-4000-8000-000000000001",
            tenant_id=alpha,
            record_class=RETENTION_MOD.RetentionClass.AUDIT_LOGS,
            created_at=start,
            payload_sha256="0" * 64,
        )
    )
    engine.set_consent(
        RETENTION_MOD.Consent(tenant_id=alpha, device_id=None, revoked_at=start + timedelta(days=1))
    )

    clock.advance(timedelta(days=10))
    sweep_mid = engine.sweep(dry_run=False)
    assert sweep_mid.decisions[0].action == RETENTION_MOD.Action.RETAINED
    assert sweep_mid.tombstones == ()

    clock.advance(timedelta(days=360))
    sweep_ttl = engine.sweep(dry_run=False)
    assert sweep_ttl.decisions[0].action == RETENTION_MOD.Action.EXPIRED_TTL
    assert sweep_ttl.tombstones == ()
    assert engine.audit_counts[-1][(alpha, "audit_logs", "expired_ttl")] == 1

    # Audit events distinguish passive discovery from compute participation and keep unverified claims explicit.
    passive_ev = _make_event(
        event_id="a4000001-0000-4000-8000-000000000002",
        event_type="consent.passive_discovery_granted",
        operation_domain="consent",
        actor_category="human_user",
        action="consent.grant_passive_discovery",
        metadata={
            "capability": "passive_discovery",
            "passive_discovery_only": True,
            "operational_approval_granted": False,
            "source_id": "boinc-local-rpc",
            "source_record_id": "synth-rec-001",
            "unverified_claim": True,
        },
    )
    validated = validate_audit_event(passive_ev, SPEC)
    assert validated["source_collection"] == "user_data"
    assert validated["metadata"]["unverified_claim"] is True
    assert validated["metadata"]["operational_approval_granted"] is False

    for bad_col in ("hardware_catalog", "software_catalog"):
        bad = _make_event(event_id="a4000001-0000-4000-8000-000000000003")
        bad["source_collection"] = bad_col
        with pytest.raises(AuditError) as exc_col:
            validate_audit_event(bad, SPEC)
        assert exc_col.value.code == AuditErrorCode.COLLECTION_BOUNDARY_VIOLATION


def test_unexercised_capabilities_explicit_and_zero_mutations() -> None:
    report = build_st02_verification_report()
    assert report["work_item"] == WORK_ITEM_ID
    assert report["issue"] == ISSUE_NUMBER
    assert report["offline_only"] is True
    assert report["synthetic_only"] is True
    assert report["operational_approval_granted"] is False
    assert report["passive_discovery_only"] is True
    assert report["receipts_or_docs_mutated"] is False

    statuses = {entry["status"] for entry in report["unexercised_capabilities"]}
    assert statuses == {"not_run", "not_supported", "unknown"}
    for entry in report["unexercised_capabilities"]:
        assert entry["verified_offline"] is False
        assert entry["operational_approval_granted"] is False
        assert entry["detail"].strip()

    for path, digest in PINNED_SHA256_AT_LOAD.items():
        assert hashlib.sha256(path.read_bytes()).hexdigest() == digest
