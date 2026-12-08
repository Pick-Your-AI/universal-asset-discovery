"""Offline stdlib-only ST01 contract tests for UAD-E19-WP06-T01-ST01 (#1436).

Validates every documented read surface in ``docs/sources/integration-matrix.md``
and ``tests/fixtures/sources/e19-wp06-adapter-capability-matrix.json`` against
cited vendor schemas, pinned upstream fixtures, and live repo adapter modules
via ``tests/fixtures/architecture/e19-wp06-st01/review_source_evidence_bindings.json``:

  - Every read surface across BOINC, Folding@home, Fleet, and osquery resolves
    to a pinned repo fixture or vendor schema spec with exact source versions.
  - Zero rows or bindings claim an undocumented permission bypass or
    production verification; passive discovery stays read-only.
  - Bounded-cardinality labels (closed enums from ``ops/observability/log-schema.json``;
    zero unit/tenant/serial keys) and single-line scrubbed messages.
  - Restricted lineage isolation via opaque ``auditref://user_data/...``
    tokens with ``collection_boundary == "user_data_ref_only"``.
  - 4A tombstone and legal-hold precedence on a single platform backup
    schedule (legal_hold > tombstone > expired_ttl > kept).
  - One-writer boundaries across ``user_data``, ``hardware_catalog``,
    ``software_catalog`` (pinned to ``database/architecture/storage/access_matrix.json``)
    and single-writer artifact leases with independent reviewers.
  - Fail-closed negative controls (NC-01..NC-20).

100% offline, Python 3.12+ stdlib + pytest only, synthetic fixtures only.
"""

from __future__ import annotations

import copy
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

DOC_PATH = ROOT / "docs" / "sources" / "integration-matrix.md"
PARENT_FIXTURE_PATH = ROOT / "tests" / "fixtures" / "sources" / "e19-wp06-adapter-capability-matrix.json"
PARENT_VERIFIER_PATH = ROOT / "tests" / "contracts" / "e19_wp06_record_adapters_their_operating.py"
ST01_FIXTURE_PATH = (
    ROOT
    / "tests"
    / "fixtures"
    / "architecture"
    / "e19-wp06-st01"
    / "review_source_evidence_bindings.json"
)
OBS_SCHEMA_PATH = ROOT / "schemas" / "observations" / "v1.json"
ACCESS_MATRIX_PATH = ROOT / "database" / "architecture" / "storage" / "access_matrix.json"
LOG_SCHEMA_PATH = ROOT / "ops" / "observability" / "log-schema.json"
E04_UPSTREAM_PATH = ROOT / "tests" / "fixtures" / "planning" / "e04" / "upstream.json"
E04_DISCOVERY_DOC_PATH = ROOT / "docs" / "planning" / "e04" / "discovery.md"
E05_UPSTREAM_PATH = ROOT / "tests" / "fixtures" / "planning" / "e05" / "upstream.json"
FLEET_ASSESS_PATH = ROOT / "tests" / "fixtures" / "uad" / "fleet-osquery" / "fleet-architecture-assessment.json"
OSQUERY_INT_PATH = ROOT / "tests" / "fixtures" / "uad" / "fleet-osquery" / "osquery-integration.json"
BOINC_MOD_PATH = ROOT / "collectors" / "boinc" / "boinc-rpc-api-integration" / "boinc_rpc_client.py"
FAH_MOD_PATH = ROOT / "collectors" / "foldingathome" / "client.py"
OSQUERY_MOD_PATH = ROOT / "collectors" / "osquery" / "osquery-integration" / "osquery_policy.py"

UUID_RE = re.compile(r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b")
LOCAL_HOME_PATH_RE = re.compile(
    r"(?i)(?:/Users/[A-Za-z0-9._-]+/|/home/[A-Za-z0-9._-]+/|C:\\\\?Users\\\\?[A-Za-z0-9._-]+\\\\?)"
)
SECRET_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"), "private_key_block"),
    (re.compile(r"AKIA[0-9A-Z]{16}"), "aws_access_key"),
    (re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"), "github_token"),
    (re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}"), "slack_token"),
    (re.compile(r"AIza[0-9A-Za-z_-]{20,}"), "google_api_key"),
    (re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"), "jwt"),
)


def _load_unique_module(mod_name: str, path: Path) -> Any:
    """Load a module registering a unique sys.modules key before exec_module."""
    existing = sys.modules.get(mod_name)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(mod_name, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[mod_name] = mod
    spec.loader.exec_module(mod)
    return mod


PARENT = _load_unique_module("uad_e19_wp06_st01_parent_verifier", PARENT_VERIFIER_PATH)
BOINC_MOD = _load_unique_module("uad_e19_wp06_st01_boinc_rpc", BOINC_MOD_PATH)
FAH_MOD = _load_unique_module("uad_e19_wp06_st01_fah_client", FAH_MOD_PATH)
OSQUERY_MOD = _load_unique_module("uad_e19_wp06_st01_osquery_policy", OSQUERY_MOD_PATH)

DOC_TEXT = DOC_PATH.read_text(encoding="utf-8")
PARENT_FIXTURE = json.loads(PARENT_FIXTURE_PATH.read_text(encoding="utf-8"))
ST01_FIXTURE_TEXT = ST01_FIXTURE_PATH.read_text(encoding="utf-8")
ST01_FIXTURE = json.loads(ST01_FIXTURE_TEXT)
OBS_SCHEMA = json.loads(OBS_SCHEMA_PATH.read_text(encoding="utf-8"))
ACCESS_MATRIX = json.loads(ACCESS_MATRIX_PATH.read_text(encoding="utf-8"))
LOG_SCHEMA = json.loads(LOG_SCHEMA_PATH.read_text(encoding="utf-8"))
E04_UPSTREAM = json.loads(E04_UPSTREAM_PATH.read_text(encoding="utf-8"))
E04_DISCOVERY_DOC = E04_DISCOVERY_DOC_PATH.read_text(encoding="utf-8")
E05_UPSTREAM = json.loads(E05_UPSTREAM_PATH.read_text(encoding="utf-8"))
FLEET_ASSESS = json.loads(FLEET_ASSESS_PATH.read_text(encoding="utf-8"))
OSQUERY_INT = json.loads(OSQUERY_INT_PATH.read_text(encoding="utf-8"))


class EvidenceBindingError(ValueError):
    """Fail-closed validation error carrying a machine-checkable error code."""

    def __init__(self, code: str, detail: str) -> None:
        super().__init__(f"{code}: {detail}")
        self.code = code
        self.detail = detail


def _reconcile_4a_record(record: dict[str, Any]) -> str:
    """Apply ADR 0003 4A restore-time precedence: legal_hold > tombstone > expired_ttl > kept."""
    if record.get("active_legal_hold") is True:
        return "held"
    if record.get("tombstoned") is True:
        return "removed"
    if record.get("expired_ttl") is True:
        return "removed"
    return "kept"


def _validate_read_surface_bindings(
    parent_fixture: dict[str, Any],
    st01_fixture: dict[str, Any],
    e04_upstream: dict[str, Any],
    e04_discovery_doc: str,
    e05_upstream: dict[str, Any],
    fleet_assess: dict[str, Any],
    osquery_int: dict[str, Any],
) -> None:
    """Validate every documented read surface against cited vendor schema or pinned fixture."""
    matrix_rows = parent_fixture.get("adapter_rows", [])
    binding_rows = st01_fixture.get("read_surface_evidence_bindings", [])

    if [r["row_id"] for r in matrix_rows] != [r["row_id"] for r in binding_rows]:
        raise EvidenceBindingError(
            "binding_row_order_mismatch",
            "read_surface_evidence_bindings must match adapter_rows order",
        )

    e04_rpcs = {item["rpc"]: item for item in e04_upstream.get("allowlisted_rpcs", [])}
    e05_surfaces = {
        item["surface"]: item for item in e05_upstream.get("allowlisted_read_surfaces", [])
    }
    fleet_caps = {
        row["id"]: row
        for row in fleet_assess.get("capability_rows", [])
        if row.get("source") == "fleet"
    }
    osq_tables = {
        tbl["table"]: tbl for tbl in osquery_int.get("capabilities", {}).get("tables", [])
    }

    for matrix_row, bind_row in zip(matrix_rows, binding_rows):
        row_id = matrix_row["row_id"]
        adapter_id = matrix_row["adapter_id"]
        if bind_row.get("adapter_id") != adapter_id:
            raise EvidenceBindingError(
                "binding_adapter_mismatch",
                f"{row_id} adapter_id {bind_row.get('adapter_id')!r} != {adapter_id!r}",
            )
        if bind_row.get("pinned_source_version") != matrix_row.get("pinned_source_version"):
            raise EvidenceBindingError(
                "binding_version_mismatch",
                f"{row_id} pinned_source_version mismatch",
            )
        if bind_row.get("undocumented_bypass_claimed") is not False:
            raise EvidenceBindingError(
                "undocumented_bypass_claimed",
                f"{row_id} binding row claims undocumented bypass",
            )
        if bind_row.get("production_verified") is not False:
            raise EvidenceBindingError(
                "production_verification_claimed",
                f"{row_id} binding row claims production verification",
            )

        pinned_artifact = (ROOT / bind_row.get("pinned_fixture_path", "")).resolve()
        if not pinned_artifact.is_file() or not str(pinned_artifact).startswith(str(ROOT)):
            raise EvidenceBindingError(
                "missing_evidence_binding_file",
                f"{row_id} missing pinned_fixture_path {bind_row.get('pinned_fixture_path')!r}",
            )
        module_artifact = (ROOT / bind_row.get("adapter_module_path", "")).resolve()
        if not module_artifact.is_file() or not str(module_artifact).startswith(str(ROOT)):
            raise EvidenceBindingError(
                "missing_evidence_binding_file",
                f"{row_id} missing adapter_module_path {bind_row.get('adapter_module_path')!r}",
            )

        surface_bindings = bind_row.get("surface_bindings", [])
        by_surface = {entry["surface"]: entry for entry in surface_bindings}
        expected_surfaces = list(matrix_row.get("allowlisted_reads", []))
        if list(by_surface) != expected_surfaces:
            missing = [s for s in expected_surfaces if s not in by_surface]
            raise EvidenceBindingError(
                "read_surface_unbound",
                f"{row_id} unbound or mismatched read surfaces: missing={missing!r}",
            )

        for surface in expected_surfaces:
            entry = by_surface[surface]
            cited_rel = entry.get("cited_artifact", "")
            cited_path = (ROOT / cited_rel).resolve()
            if not cited_rel or not cited_path.is_file() or not str(cited_path).startswith(str(ROOT)):
                raise EvidenceBindingError(
                    "missing_evidence_binding_file",
                    f"{row_id}:{surface} missing cited_artifact {cited_rel!r}",
                )
            if entry.get("target_collection") != "user_data":
                raise EvidenceBindingError(
                    "non_user_data_target",
                    f"{row_id}:{surface} must target user_data",
                )
            if not entry.get("vendor_ref"):
                raise EvidenceBindingError(
                    "missing_vendor_ref",
                    f"{row_id}:{surface} missing vendor_ref",
                )

            if row_id == "BOINC-GUI-RPC-READ":
                rpc_spec = e04_rpcs.get(surface)
                if rpc_spec is None or rpc_spec.get("policy") != "ALLOW_PASSIVE_READ":
                    raise EvidenceBindingError(
                        "vendor_spec_mismatch",
                        f"{row_id}:{surface} not allowlisted in e04/upstream.json",
                    )
                if entry.get("runtime_allowlisted") != (surface in BOINC_MOD.ALLOWED_RPC_OPS):
                    raise EvidenceBindingError(
                        "vendor_spec_mismatch",
                        f"{row_id}:{surface} runtime_allowlisted disagrees with boinc_rpc_client.py",
                    )
            elif row_id == "BOINC-LOCAL-STATE-PROBE":
                if surface not in e04_discovery_doc:
                    raise EvidenceBindingError(
                        "vendor_spec_mismatch",
                        f"{row_id}:{surface} missing from docs/planning/e04/discovery.md",
                    )
            elif row_id == "FAH-BASTET-WS-READ":
                fah_spec = e05_surfaces.get(surface)
                if fah_spec is None or fah_spec.get("policy") != "ALLOW_PASSIVE_READ":
                    raise EvidenceBindingError(
                        "vendor_spec_mismatch",
                        f"{row_id}:{surface} not allowlisted in e05/upstream.json",
                    )
                if surface != "initial_websocket_snapshot" and surface not in FAH_MOD.ALLOWED_READ_BRANCHES:
                    raise EvidenceBindingError(
                        "vendor_spec_mismatch",
                        f"{row_id}:{surface} missing from client.py ALLOWED_READ_BRANCHES",
                    )
            elif row_id in ("FLEET-REST-OBSERVER-INVENTORY", "FLEET-REST-GATED-SURFACES"):
                assess_id = entry.get("assessment_id")
                if assess_id is not None:
                    cap_row = fleet_caps.get(assess_id)
                    if cap_row is None or cap_row.get("operation") != surface:
                        raise EvidenceBindingError(
                            "vendor_spec_mismatch",
                            f"{row_id}:{surface} assessment_id {assess_id!r} missing or op mismatch",
                        )
                    if cap_row.get("support_status") not in {"supported", "supported-with-gates"}:
                        raise EvidenceBindingError(
                            "vendor_spec_mismatch",
                            f"{row_id}:{surface} unexpected support_status {cap_row.get('support_status')!r}",
                        )
                    refs = {ev.get("ref") for ev in cap_row.get("evidence", [])}
                    if entry["vendor_ref"] not in refs:
                        raise EvidenceBindingError(
                            "vendor_spec_mismatch",
                            f"{row_id}:{surface} vendor_ref {entry['vendor_ref']!r} not in {sorted(refs)}",
                        )
            elif row_id == "OSQUERY-ALLOWLISTED-TABLES":
                tbl_spec = osq_tables.get(surface)
                policy_obj = OSQUERY_MOD.TABLE_POLICIES.get(surface)
                if tbl_spec is None or policy_obj is None:
                    raise EvidenceBindingError(
                        "vendor_spec_mismatch",
                        f"{row_id}:{surface} missing from osquery-integration.json or osquery_policy.py",
                    )
                if entry["vendor_ref"] != tbl_spec["spec_path"] or entry["vendor_ref"] != policy_obj.spec_path:
                    raise EvidenceBindingError(
                        "vendor_spec_mismatch",
                        f"{row_id}:{surface} spec_path mismatch: {entry['vendor_ref']!r}",
                    )
                if set(entry.get("restricted_columns", [])) != set(tbl_spec.get("restricted", [])):
                    raise EvidenceBindingError(
                        "vendor_spec_mismatch",
                        f"{row_id}:{surface} restricted_columns mismatch",
                    )

        if row_id == "FAH-LEGACY-V7-UNSELECTED":
            excluded = bind_row.get("excluded_unselected_transports", [])
            unselected = e05_upstream.get("documented_transport", {}).get("unselected_transports", [])
            if not excluded or not set(excluded) <= set(unselected):
                raise EvidenceBindingError(
                    "vendor_spec_mismatch",
                    "FAH-LEGACY-V7-UNSELECTED must match e05 unselected_transports",
                )
            if e05_upstream.get("documented_transport", {}).get("legacy_v7_compatibility") != "unverified":
                raise EvidenceBindingError(
                    "vendor_spec_mismatch",
                    "legacy_v7_compatibility must remain unverified",
                )


def _validate_logging_and_auditref(st01_fixture: dict[str, Any]) -> None:
    """Enforce bounded-cardinality labels, single-line scrubbed messages, and auditref://user_data/..."""
    policy = st01_fixture["bounded_cardinality_and_logging_policy"]
    allowed_label_keys = set(policy["allowed_label_keys"])
    forbidden_unbounded = set(policy["forbidden_unbounded_keys"])
    allowed_enums = {k: set(v) for k, v in policy["allowed_label_enums"].items()}
    line_re = re.compile(policy["single_line_message_regex"])
    audit_ref_re = re.compile(policy["audit_ref_regex"])
    forbidden_markers = tuple(policy["synthetic_forbidden_markers"])

    for evt in policy["positive_review_events"]:
        evt_id = evt.get("event_id", "<unknown>")
        labels = evt.get("labels", {})
        for key, val in labels.items():
            if key in forbidden_unbounded or key not in allowed_label_keys:
                raise EvidenceBindingError(
                    "unbounded_label_cardinality",
                    f"{evt_id} uses forbidden/unbounded label key {key!r}",
                )
            if key in allowed_enums and val not in allowed_enums[key]:
                raise EvidenceBindingError(
                    "undeclared_label_value",
                    f"{evt_id} label {key}={val!r} outside bounded enum",
                )
        if set(labels.keys()) != allowed_label_keys:
            raise EvidenceBindingError(
                "unbounded_label_cardinality",
                f"{evt_id} label key set mismatch",
            )

        msg = evt.get("message", "")
        if not line_re.fullmatch(msg):
            raise EvidenceBindingError(
                "multiline_or_unscrubbed_message",
                f"{evt_id} message violates single-line scrubbed regex",
            )
        if UUID_RE.search(msg) or LOCAL_HOME_PATH_RE.search(msg):
            raise EvidenceBindingError(
                "multiline_or_unscrubbed_message",
                f"{evt_id} message leaks raw UUID or local path",
            )
        for marker in forbidden_markers:
            if marker in msg:
                raise EvidenceBindingError(
                    "multiline_or_unscrubbed_message",
                    f"{evt_id} message leaks forbidden marker {marker!r}",
                )
        for rx, secret_label in SECRET_PATTERNS:
            if rx.search(msg):
                raise EvidenceBindingError(
                    "multiline_or_unscrubbed_message",
                    f"{evt_id} message leaks secret pattern {secret_label}",
                )

        audit_ref = evt.get("audit_ref")
        boundary = evt.get("collection_boundary")
        if audit_ref is not None:
            if not isinstance(audit_ref, str) or ".." in audit_ref or not audit_ref_re.fullmatch(audit_ref):
                raise EvidenceBindingError(
                    "invalid_audit_ref",
                    f"{evt_id} invalid audit_ref {audit_ref!r}",
                )
            if boundary != "user_data_ref_only":
                raise EvidenceBindingError(
                    "collection_boundary_mismatch",
                    f"{evt_id} collection_boundary {boundary!r} != 'user_data_ref_only'",
                )


def _validate_four_a_and_one_writer(
    st01_fixture: dict[str, Any],
    access_matrix: dict[str, Any],
) -> None:
    """Enforce 4A tombstone/legal-hold precedence and one-writer schema/lease boundaries."""
    four_a = st01_fixture["four_a_retention_tombstone_precedence"]
    if four_a.get("backup_schedule_mode") != "single_platform_schedule":
        raise EvidenceBindingError(
            "per_tenant_backup_schedule_forbidden",
            "4A requires single_platform_schedule",
        )
    if four_a.get("per_tenant_backup_schedules_allowed") is not False:
        raise EvidenceBindingError(
            "per_tenant_backup_schedule_forbidden",
            "per_tenant_backup_schedules_allowed must be False",
        )
    if four_a.get("tombstone_storage_schema") != "user_data":
        raise EvidenceBindingError(
            "tombstone_schema_violation",
            "tombstones must remain in user_data",
        )
    if tuple(four_a.get("covered_schemas", ())) != ("user_data", "hardware_catalog", "software_catalog"):
        raise EvidenceBindingError(
            "three_collections_mismatch",
            "4A backup coverage must match three collections",
        )

    for rec in four_a.get("reconciliation_records", []):
        computed = _reconcile_4a_record(rec)
        expected = rec.get("expected_disposition")
        if computed != expected:
            if rec.get("active_legal_hold") is True and expected != "held":
                raise EvidenceBindingError(
                    "legal_hold_precedence_violated",
                    f"{rec.get('record_id')} legal hold overridden by {expected!r}",
                )
            if rec.get("tombstoned") is True and expected == "kept":
                raise EvidenceBindingError(
                    "tombstone_resurrection_forbidden",
                    f"{rec.get('record_id')} tombstoned record resurrected as kept",
                )
            raise EvidenceBindingError(
                "four_a_reconciliation_mismatch",
                f"{rec.get('record_id')} computed {computed!r} != {expected!r}",
            )

    ow = st01_fixture["one_writer_boundaries"]
    expected_schema_writer = {
        "user_data": "uad_ingest_writer",
        "hardware_catalog": "uad_hw_catalog_writer",
        "software_catalog": "uad_sw_catalog_writer",
    }
    grants = access_matrix.get("grants", {})
    for schema_name, writer_spec in ow["schema_writers"].items():
        writers = writer_spec.get("assigned_writers", [])
        if len(writers) != 1:
            raise EvidenceBindingError(
                "competing_writer_refused",
                f"{schema_name} must have exactly one writer, got {writers!r}",
            )
        writer_role = writers[0]
        if writer_role != expected_schema_writer.get(schema_name):
            raise EvidenceBindingError(
                "catalog_writer_boundary_violation",
                f"{schema_name} writer {writer_role!r} violates one-writer schema boundary",
            )
        role_grants = grants.get(writer_role, {})
        for tbl in writer_spec.get("allowed_tables", []):
            if tbl not in role_grants:
                raise EvidenceBindingError(
                    "missing_writer_grant",
                    f"{writer_role} missing grant on {tbl}",
                )
        for granted_tbl in role_grants:
            if not granted_tbl.startswith(f"{schema_name}."):
                raise EvidenceBindingError(
                    "cross_schema_writer_violation",
                    f"{writer_role} granted write outside {schema_name}: {granted_tbl}",
                )

    for ro_role in ow["read_only_roles"]:
        for tbl, ops in grants.get(ro_role, {}).items():
            write_ops = [op for op in ops if op != "SELECT"]
            if write_ops:
                raise EvidenceBindingError(
                    "reader_write_violation",
                    f"read-only role {ro_role} granted {write_ops!r} on {tbl}",
                )

    seen_artifacts: set[str] = set()
    for lease in ow["artifact_writer_leases"]:
        lease_id = lease.get("lease_id", "<unknown>")
        artifact = lease.get("artifact_path", "")
        if artifact in seen_artifacts:
            raise EvidenceBindingError(
                "overlapping_artifact_scope",
                f"duplicate lease on {artifact}",
            )
        seen_artifacts.add(artifact)
        writers = lease.get("assigned_writers", [])
        if len(writers) != 1:
            raise EvidenceBindingError(
                "competing_writer_refused",
                f"{lease_id} must have exactly one writer",
            )
        if lease.get("reviewer") == writers[0]:
            raise EvidenceBindingError(
                "self_review_forbidden",
                f"{lease_id} reviewer equals writer {writers[0]!r}",
            )


def validate_st01_bundle(
    doc_text: str,
    parent_fixture: dict[str, Any],
    st01_fixture: dict[str, Any],
    access_matrix: dict[str, Any],
    *,
    e04_upstream: dict[str, Any] = E04_UPSTREAM,
    e04_discovery_doc: str = E04_DISCOVERY_DOC,
    e05_upstream: dict[str, Any] = E05_UPSTREAM,
    fleet_assess: dict[str, Any] = FLEET_ASSESS,
    osquery_int: dict[str, Any] = OSQUERY_INT,
) -> None:
    """Validate the ST01 source evidence bindings bundle end-to-end, failing closed."""
    if (
        st01_fixture.get("synthetic_only") is not True
        or st01_fixture.get("contains_real_pii_or_serials") is not False
        or st01_fixture.get("operational_approval_granted") is not False
        or st01_fixture.get("passive_discovery_only") is not True
        or st01_fixture.get("compute_opt_in_required") is not True
    ):
        raise EvidenceBindingError(
            "non_synthetic_or_approval_violation",
            "ST01 fixture must remain synthetic-only, passive-only, and unapproved for prod",
        )
    if st01_fixture.get("undocumented_bypass_claimed") is not False:
        raise EvidenceBindingError(
            "undocumented_bypass_claimed",
            "top-level undocumented_bypass_claimed must be false",
        )
    if st01_fixture.get("production_verified") is not False:
        raise EvidenceBindingError(
            "production_verification_claimed",
            "top-level production_verified must be false",
        )

    for errs in (
        PARENT.verify_doc_parity(doc_text, parent_fixture),
        PARENT.verify_no_passive_workload_execution(doc_text, parent_fixture),
        PARENT.verify_no_bypass_or_production_claims(doc_text, parent_fixture),
    ):
        if errs:
            first = errs[0]
            raise EvidenceBindingError(first.split(":", 1)[0], first)

    _validate_read_surface_bindings(
        parent_fixture,
        st01_fixture,
        e04_upstream,
        e04_discovery_doc,
        e05_upstream,
        fleet_assess,
        osquery_int,
    )
    _validate_logging_and_auditref(st01_fixture)
    _validate_four_a_and_one_writer(st01_fixture, access_matrix)


# ---------------------------------------------------------------------------
# 1. Deliverables, pinned SHA-256 inputs, and repo hygiene
# ---------------------------------------------------------------------------


def test_st01_deliverables_pinned_inputs_and_repo_hygiene() -> None:
    for required_path in (
        DOC_PATH,
        PARENT_FIXTURE_PATH,
        PARENT_VERIFIER_PATH,
        ST01_FIXTURE_PATH,
        OBS_SCHEMA_PATH,
        ACCESS_MATRIX_PATH,
        LOG_SCHEMA_PATH,
    ):
        assert required_path.is_file(), required_path

    assert not (ROOT / "db").exists()
    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()

    assert ST01_FIXTURE["work_item"] == "UAD-E19-WP06-T01-ST01"
    assert ST01_FIXTURE["issue_number"] == 1436
    assert ST01_FIXTURE["parent_work_item"] == "UAD-E19-WP06-T01"
    assert ST01_FIXTURE["parent_issue_number"] == 1415
    assert ST01_FIXTURE["deliverables"] == ["docs/sources/integration-matrix.md"]
    assert ST01_FIXTURE["synthetic_only"] is True
    assert ST01_FIXTURE["contains_real_pii_or_serials"] is False
    assert ST01_FIXTURE["operational_approval_granted"] is False
    assert ST01_FIXTURE["production_verified"] is False
    assert ST01_FIXTURE["undocumented_bypass_claimed"] is False
    assert ST01_FIXTURE["passive_discovery_only"] is True
    assert ST01_FIXTURE["compute_opt_in_required"] is True

    for pin in ST01_FIXTURE["pinned_inputs"]:
        target = (ROOT / pin["path"]).resolve()
        assert target.is_file(), pin["path"]
        assert str(target).startswith(str(ROOT)), pin["path"]
        actual = "sha256:" + hashlib.sha256(target.read_bytes()).hexdigest()
        assert actual == pin["sha256"], (pin["path"], actual, pin["sha256"])

    self_text = Path(__file__).read_text(encoding="utf-8")
    for label, text in (
        ("integration-matrix.md", DOC_TEXT),
        ("review_source_evidence_bindings.json", ST01_FIXTURE_TEXT),
        ("test_e19_wp06_st01", self_text),
    ):
        assert LOCAL_HOME_PATH_RE.search(text) is None, label
        for rx, secret_kind in SECRET_PATTERNS:
            assert rx.search(text) is None, (label, secret_kind)


# ---------------------------------------------------------------------------
# 2. Parent T01 verifier parity & ST01 read-surface evidence bindings
# ---------------------------------------------------------------------------


def test_parent_t01_verifier_and_st01_positive_bundle_pass() -> None:
    assert PARENT.verify_doc_parity(DOC_TEXT, PARENT_FIXTURE) == []
    assert PARENT.verify_no_passive_workload_execution(DOC_TEXT, PARENT_FIXTURE) == []
    assert PARENT.verify_no_bypass_or_production_claims(DOC_TEXT, PARENT_FIXTURE) == []
    assert PARENT.verify_pinned_inputs(ROOT, PARENT_FIXTURE) == []
    assert PARENT.verify_relative_links(DOC_PATH, ROOT) == []
    assert PARENT.verify_three_collections_and_examples(PARENT_FIXTURE, OBS_SCHEMA) == []
    assert PARENT.verify_vendor_and_adapter_alignment(ROOT, PARENT_FIXTURE) == []

    validate_st01_bundle(
        DOC_TEXT,
        copy.deepcopy(PARENT_FIXTURE),
        copy.deepcopy(ST01_FIXTURE),
        copy.deepcopy(ACCESS_MATRIX),
    )


def test_log_schema_enum_and_regex_alignment() -> None:
    """Confirm bounded-cardinality enums and regexes match ops/observability/log-schema.json."""
    policy = ST01_FIXTURE["bounded_cardinality_and_logging_policy"]
    assert policy["audit_ref_regex"] == LOG_SCHEMA["properties"]["audit_ref"]["pattern"]
    assert policy["single_line_message_regex"] == LOG_SCHEMA["properties"]["message"]["pattern"]
    assert policy["allowed_label_enums"]["component"] == LOG_SCHEMA["properties"]["component"]["enum"]
    assert policy["allowed_label_enums"]["outcome"] == LOG_SCHEMA["properties"]["outcome"]["enum"]
    assert policy["allowed_label_enums"]["error_code"] == LOG_SCHEMA["properties"]["error_code"]["enum"]

    bc_props = LOG_SCHEMA["$defs"]["bounded_context"]["properties"]
    assert policy["allowed_label_enums"]["stage"] == bc_props["stage"]["enum"]
    assert policy["allowed_label_enums"]["source_namespace"] == bc_props["source_namespace"]["enum"]
    assert policy["allowed_label_enums"]["environment"] == bc_props["environment"]["enum"]
    assert policy["allowed_label_enums"]["collection_boundary"] == bc_props["collection_boundary"]["enum"]


@pytest.mark.parametrize(
    "case",
    ST01_FIXTURE["positive_controls"],
    ids=[c["case_id"] for c in ST01_FIXTURE["positive_controls"]],
)
def test_st01_positive_controls_pass(case: dict[str, Any]) -> None:
    assert case["case_id"]
    validate_st01_bundle(
        DOC_TEXT,
        copy.deepcopy(PARENT_FIXTURE),
        copy.deepcopy(ST01_FIXTURE),
        copy.deepcopy(ACCESS_MATRIX),
    )


# ---------------------------------------------------------------------------
# 3. Fail-closed negative controls (NC-01..NC-20)
# ---------------------------------------------------------------------------


def _apply_negative_mutation(
    doc_text: str,
    parent_fixture: dict[str, Any],
    st01_fixture: dict[str, Any],
    access_matrix: dict[str, Any],
    mutation: dict[str, Any],
) -> tuple[str, dict[str, Any], dict[str, Any], dict[str, Any]]:
    target = mutation["target"]
    if target == "drop_surface_binding":
        row_id = mutation["row_id"]
        surface = mutation["surface"]
        for row in st01_fixture["read_surface_evidence_bindings"]:
            if row["row_id"] == row_id:
                row["surface_bindings"] = [
                    sb for sb in row["surface_bindings"] if sb["surface"] != surface
                ]
    elif target == "patch_surface_binding":
        row_id = mutation["row_id"]
        surface = mutation["surface"]
        for row in st01_fixture["read_surface_evidence_bindings"]:
            if row["row_id"] == row_id:
                for sb in row["surface_bindings"]:
                    if sb["surface"] == surface:
                        sb.update(mutation["patch"])
    elif target == "patch_binding_row":
        row_id = mutation["row_id"]
        for row in st01_fixture["read_surface_evidence_bindings"]:
            if row["row_id"] == row_id:
                row.update(mutation["patch"])
    elif target == "event_labels":
        evt_id = mutation["event_id"]
        for evt in st01_fixture["bounded_cardinality_and_logging_policy"]["positive_review_events"]:
            if evt["event_id"] == evt_id:
                if "add_label" in mutation:
                    evt["labels"].update(mutation["add_label"])
                if "patch_labels" in mutation:
                    evt["labels"].update(mutation["patch_labels"])
    elif target == "event_message":
        evt_id = mutation["event_id"]
        for evt in st01_fixture["bounded_cardinality_and_logging_policy"]["positive_review_events"]:
            if evt["event_id"] == evt_id:
                evt["message"] = mutation["message"]
    elif target == "event_field":
        evt_id = mutation["event_id"]
        for evt in st01_fixture["bounded_cardinality_and_logging_policy"]["positive_review_events"]:
            if evt["event_id"] == evt_id:
                evt.update(mutation["patch"])
    elif target == "reconciliation_record":
        rec_id = mutation["record_id"]
        for rec in st01_fixture["four_a_retention_tombstone_precedence"]["reconciliation_records"]:
            if rec["record_id"] == rec_id:
                rec.update(mutation["patch"])
    elif target == "four_a_field":
        st01_fixture["four_a_retention_tombstone_precedence"].update(mutation["patch"])
    elif target == "schema_writer":
        schema = mutation["schema"]
        st01_fixture["one_writer_boundaries"]["schema_writers"][schema].update(mutation["patch"])
    elif target == "access_matrix_grant":
        role = mutation["role"]
        table = mutation["table"]
        access_matrix["grants"][role][table] = list(mutation["operations"])
    elif target == "artifact_lease":
        lease_id = mutation["lease_id"]
        for lease in st01_fixture["one_writer_boundaries"]["artifact_writer_leases"]:
            if lease["lease_id"] == lease_id:
                lease.update(mutation["patch"])
    else:
        raise AssertionError(f"Unsupported mutation target: {target}")
    return doc_text, parent_fixture, st01_fixture, access_matrix


@pytest.mark.parametrize(
    "control",
    ST01_FIXTURE["negative_controls"],
    ids=[c["case_id"] for c in ST01_FIXTURE["negative_controls"]],
)
def test_st01_negative_controls_fail_closed(control: dict[str, Any]) -> None:
    doc_text, parent_fix, st01_fix, matrix = _apply_negative_mutation(
        DOC_TEXT,
        copy.deepcopy(PARENT_FIXTURE),
        copy.deepcopy(ST01_FIXTURE),
        copy.deepcopy(ACCESS_MATRIX),
        control["mutation"],
    )
    with pytest.raises(EvidenceBindingError) as exc_info:
        validate_st01_bundle(doc_text, parent_fix, st01_fix, matrix)
    assert exc_info.value.code == control["expected_error_code"], (
        control["case_id"],
        exc_info.value.code,
        exc_info.value.detail,
    )
