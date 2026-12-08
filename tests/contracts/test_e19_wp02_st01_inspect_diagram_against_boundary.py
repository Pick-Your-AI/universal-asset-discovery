"""Offline stdlib-only ST01 contract tests for UAD-E19-WP02-T01-ST01 (#1432).

Inspects the phased discovery diagram and boundary contracts in
``docs/architecture/discovery.md`` against
``tests/fixtures/architecture/e19-wp02-st01/inspect_diagram_against_boundary.json``
and the parent T01 verifier
(``tests/contracts/e19_wp02_draw_trust_boundaries_phased_dat.py``):

  - Component ownership and flow direction for every depicted hop (H1..H8)
    and explicit ``unknown_ownership`` for unresolved routes
    (H_UNRESOLVED_QUEUE, H_UNRESOLVED_RAW_EXPORT, H_UNRESOLVED_DAEMON_M2),
    plus blocked cross-zone compute route (TZ-1 -> TZ-EXEC).
  - Edge checklist coverage across passive_source, normalization, storage,
    and readback.
  - Bounded-cardinality labels (closed enum sets; zero unit/tenant/serial keys)
    and single-line scrubbed messages (<=256 chars, no newlines/UUIDs/markers).
  - Restricted lineage isolation via opaque ``auditref://user_data/...``
    tokens with ``collection_boundary == "user_data_ref_only"``.
  - 4A tombstone and legal-hold precedence on a single platform backup
    schedule (legal_hold > tombstone > expired_ttl > kept).
  - One-writer boundaries across ``user_data``, ``hardware_catalog``,
    ``software_catalog`` (pinned to ``database/architecture/storage/access_matrix.json``)
    and single-writer artifact leases with independent reviewers.
  - Fail-closed negative controls (NC-01..NC-18).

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

DOC_PATH = ROOT / "docs" / "architecture" / "discovery.md"
PARENT_FIXTURE_PATH = ROOT / "tests" / "fixtures" / "architecture" / "e19-wp02-discovery-flow.json"
PARENT_VERIFIER_PATH = ROOT / "tests" / "contracts" / "e19_wp02_draw_trust_boundaries_phased_dat.py"
ST01_FIXTURE_PATH = (
    ROOT
    / "tests"
    / "fixtures"
    / "architecture"
    / "e19-wp02-st01"
    / "inspect_diagram_against_boundary.json"
)
ACCESS_MATRIX_PATH = ROOT / "database" / "architecture" / "storage" / "access_matrix.json"
LOG_SCHEMA_PATH = ROOT / "ops" / "observability" / "log-schema.json"

UUID_RE = re.compile(r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b")
LOCAL_HOME_PATH_RE = re.compile(
    r"(?i)(?:/Users/[A-Za-z0-9._-]+/|/home/[A-Za-z0-9._-]+/|C:\\\\?Users\\\\?[A-Za-z0-9._-]+\\\\?)"
)
SECRET_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"), "private_key_block"),
    (re.compile(r"AKIA[0-9A-Z]{16}"), "aws_access_key"),
    (re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"), "github_token"),
    (re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}"), "slack_token"),
    (re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"), "jwt"),
)


def _load_parent_verifier() -> Any:
    """Load parent T01 verifier with a unique sys.modules key registered before exec_module."""
    mod_name = "uad_e19_wp02_st01_parent_verifier"
    existing = sys.modules.get(mod_name)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(mod_name, PARENT_VERIFIER_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[mod_name] = mod
    spec.loader.exec_module(mod)
    return mod


PARENT = _load_parent_verifier()
DOC_TEXT = DOC_PATH.read_text(encoding="utf-8")
PARENT_FIXTURE = json.loads(PARENT_FIXTURE_PATH.read_text(encoding="utf-8"))
ST01_FIXTURE_TEXT = ST01_FIXTURE_PATH.read_text(encoding="utf-8")
ST01_FIXTURE = json.loads(ST01_FIXTURE_TEXT)
ACCESS_MATRIX = json.loads(ACCESS_MATRIX_PATH.read_text(encoding="utf-8"))
LOG_SCHEMA = json.loads(LOG_SCHEMA_PATH.read_text(encoding="utf-8"))


class BoundaryInspectionError(ValueError):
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


def validate_st01_bundle(
    doc_text: str,
    parent_fixture: dict[str, Any],
    st01_fixture: dict[str, Any],
    access_matrix: dict[str, Any],
) -> None:
    """Validate the ST01 boundary inspection bundle end-to-end, failing closed on any drift."""
    # 1. Synthetic-only and passive-only baseline guards
    if (
        st01_fixture.get("synthetic_only") is not True
        or st01_fixture.get("contains_real_pii_or_serials") is not False
        or st01_fixture.get("operational_approval_granted") is not False
        or st01_fixture.get("passive_discovery_only") is not True
        or st01_fixture.get("compute_execution_controls_present") is not False
    ):
        raise BoundaryInspectionError(
            "non_synthetic_or_approval_violation",
            "ST01 fixture must remain synthetic-only, passive-only, and unapproved for prod",
        )

    # 2. Parent T01 diagram labels, table parity, and edge checklist
    diagram_errors = PARENT.verify_diagram_labels(
        doc_text, parent_fixture.get("diagram_required_labels", {})
    )
    if diagram_errors:
        first = diagram_errors[0]
        code = first.split(":", 1)[0]
        raise BoundaryInspectionError(code, first)

    parent_errors = PARENT.validate_discovery_flow(parent_fixture)
    if parent_errors:
        first = parent_errors[0]
        code = first.split(":", 1)[0]
        raise BoundaryInspectionError(code, first)

    diagram_block = PARENT.extract_mermaid_block(doc_text)
    inspection = st01_fixture["diagram_boundary_inspection"]
    if tuple(inspection.get("three_collections", ())) != PARENT.REQUIRED_COLLECTIONS:
        raise BoundaryInspectionError(
            "three_collections_mismatch",
            f"unexpected collections {inspection.get('three_collections')!r}",
        )

    for blocked in inspection.get("blocked_cross_zone_routes", []):
        marker = blocked.get("diagram_marker", "")
        if not marker or marker not in diagram_block:
            raise BoundaryInspectionError(
                "missing_diagram_label",
                f"blocked route marker {marker!r} missing from Mermaid diagram",
            )
        if blocked.get("disposition") != "denied_cross_zone":
            raise BoundaryInspectionError(
                "blocked_route_must_be_denied",
                f"route {blocked.get('route_id')} must be denied_cross_zone",
            )

    hop_contracts = inspection.get("hop_ownership_contracts", [])
    seen_hops: set[str] = set()
    for hop in hop_contracts:
        hop_id = hop.get("hop_id", "<unknown>")
        seen_hops.add(hop_id)
        if not hop.get("controlling_component"):
            raise BoundaryInspectionError(
                "missing_controlling_component",
                f"{hop_id} lacks controlling_component",
            )
        status = hop.get("ownership_status")
        owner = hop.get("primary_owner", "")
        if status == "assigned":
            if not owner or owner == "unknown_ownership":
                raise BoundaryInspectionError(
                    "assigned_hop_missing_owner",
                    f"{hop_id} missing primary_owner",
                )
        elif status == "unresolved_route":
            if owner != "unknown_ownership":
                raise BoundaryInspectionError(
                    "unresolved_route_must_name_unknown_ownership",
                    f"{hop_id} has owner {owner!r} instead of 'unknown_ownership'",
                )
        else:
            raise BoundaryInspectionError(
                "invalid_ownership_status",
                f"{hop_id} has invalid ownership_status {status!r}",
            )
        for marker in hop.get("diagram_markers", []):
            if marker not in diagram_block:
                raise BoundaryInspectionError(
                    "missing_diagram_label",
                    f"{hop_id} diagram marker {marker!r} missing from Mermaid diagram",
                )

    missing_hops = set(PARENT.REQUIRED_HOP_IDS) - seen_hops
    if missing_hops:
        raise BoundaryInspectionError(
            "missing_required_hop",
            f"missing hops {sorted(missing_hops)}",
        )

    # 3. Bounded-cardinality labels, single-line scrubbed messages, and auditref://user_data/...
    policy = st01_fixture["bounded_cardinality_and_logging_policy"]
    allowed_label_keys = set(policy["allowed_label_keys"])
    forbidden_unbounded = set(policy["forbidden_unbounded_keys"])
    allowed_enums = {k: set(v) for k, v in policy["allowed_label_enums"].items()}
    line_re = re.compile(policy["single_line_message_regex"])
    audit_ref_re = re.compile(policy["audit_ref_regex"])
    forbidden_markers = tuple(policy["synthetic_forbidden_markers"])

    for evt in policy["positive_inspection_events"]:
        evt_id = evt.get("event_id", "<unknown>")
        labels = evt.get("labels", {})
        for key, val in labels.items():
            if key in forbidden_unbounded or key not in allowed_label_keys:
                raise BoundaryInspectionError(
                    "unbounded_label_cardinality",
                    f"{evt_id} uses forbidden/unbounded label key {key!r}",
                )
            if key in allowed_enums and val not in allowed_enums[key]:
                raise BoundaryInspectionError(
                    "undeclared_label_value",
                    f"{evt_id} label {key}={val!r} outside bounded enum",
                )
        if set(labels.keys()) != allowed_label_keys:
            raise BoundaryInspectionError(
                "unbounded_label_cardinality",
                f"{evt_id} label key set mismatch",
            )

        msg = evt.get("message", "")
        if not line_re.fullmatch(msg):
            raise BoundaryInspectionError(
                "multiline_or_unscrubbed_message",
                f"{evt_id} message violates single-line scrubbed regex",
            )
        if UUID_RE.search(msg) or LOCAL_HOME_PATH_RE.search(msg):
            raise BoundaryInspectionError(
                "multiline_or_unscrubbed_message",
                f"{evt_id} message leaks raw UUID or local path",
            )
        for marker in forbidden_markers:
            if marker in msg:
                raise BoundaryInspectionError(
                    "multiline_or_unscrubbed_message",
                    f"{evt_id} message leaks forbidden marker {marker!r}",
                )
        for rx, secret_label in SECRET_PATTERNS:
            if rx.search(msg):
                raise BoundaryInspectionError(
                    "multiline_or_unscrubbed_message",
                    f"{evt_id} message leaks secret pattern {secret_label}",
                )

        audit_ref = evt.get("audit_ref")
        boundary = evt.get("collection_boundary")
        if audit_ref is not None:
            if not isinstance(audit_ref, str) or ".." in audit_ref or not audit_ref_re.fullmatch(audit_ref):
                raise BoundaryInspectionError(
                    "invalid_audit_ref",
                    f"{evt_id} invalid audit_ref {audit_ref!r}",
                )
            if boundary != "user_data_ref_only":
                raise BoundaryInspectionError(
                    "collection_boundary_mismatch",
                    f"{evt_id} collection_boundary {boundary!r} != 'user_data_ref_only'",
                )

    # 4. 4A retention tombstone & legal-hold precedence
    four_a = st01_fixture["four_a_retention_tombstone_precedence"]
    if four_a.get("backup_schedule_mode") != "single_platform_schedule":
        raise BoundaryInspectionError(
            "per_tenant_backup_schedule_forbidden",
            "4A requires single_platform_schedule",
        )
    if four_a.get("per_tenant_backup_schedules_allowed") is not False:
        raise BoundaryInspectionError(
            "per_tenant_backup_schedule_forbidden",
            "per_tenant_backup_schedules_allowed must be False",
        )
    if four_a.get("tombstone_storage_schema") != "user_data":
        raise BoundaryInspectionError(
            "tombstone_schema_violation",
            "tombstones must remain in user_data",
        )
    if tuple(four_a.get("covered_schemas", ())) != PARENT.REQUIRED_COLLECTIONS:
        raise BoundaryInspectionError(
            "three_collections_mismatch",
            "4A backup coverage must match three collections",
        )

    for rec in four_a.get("reconciliation_records", []):
        computed = _reconcile_4a_record(rec)
        expected = rec.get("expected_disposition")
        if computed != expected:
            if rec.get("active_legal_hold") is True and expected != "held":
                raise BoundaryInspectionError(
                    "legal_hold_precedence_violated",
                    f"{rec.get('record_id')} legal hold overridden by {expected!r}",
                )
            if rec.get("tombstoned") is True and expected == "kept":
                raise BoundaryInspectionError(
                    "tombstone_resurrection_forbidden",
                    f"{rec.get('record_id')} tombstoned record resurrected as kept",
                )
            raise BoundaryInspectionError(
                "four_a_reconciliation_mismatch",
                f"{rec.get('record_id')} computed {computed!r} != {expected!r}",
            )

    # 5. One-writer boundaries (schemas, access matrix roles, and artifact leases)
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
            raise BoundaryInspectionError(
                "competing_writer_refused",
                f"{schema_name} must have exactly one writer, got {writers!r}",
            )
        writer_role = writers[0]
        if writer_role != expected_schema_writer.get(schema_name):
            raise BoundaryInspectionError(
                "catalog_writer_boundary_violation",
                f"{schema_name} writer {writer_role!r} violates one-writer schema boundary",
            )
        role_grants = grants.get(writer_role, {})
        for tbl in writer_spec.get("allowed_tables", []):
            if tbl not in role_grants:
                raise BoundaryInspectionError(
                    "missing_writer_grant",
                    f"{writer_role} missing grant on {tbl}",
                )
        for granted_tbl in role_grants:
            if not granted_tbl.startswith(f"{schema_name}."):
                raise BoundaryInspectionError(
                    "cross_schema_writer_violation",
                    f"{writer_role} granted write outside {schema_name}: {granted_tbl}",
                )

    for ro_role in ow["read_only_roles"]:
        for tbl, ops in grants.get(ro_role, {}).items():
            write_ops = [op for op in ops if op != "SELECT"]
            if write_ops:
                raise BoundaryInspectionError(
                    "reader_write_violation",
                    f"read-only role {ro_role} granted {write_ops!r} on {tbl}",
                )

    seen_artifacts: set[str] = set()
    for lease in ow["artifact_writer_leases"]:
        lease_id = lease.get("lease_id", "<unknown>")
        artifact = lease.get("artifact_path", "")
        if artifact in seen_artifacts:
            raise BoundaryInspectionError(
                "overlapping_artifact_scope",
                f"duplicate lease on {artifact}",
            )
        seen_artifacts.add(artifact)
        writers = lease.get("assigned_writers", [])
        if len(writers) != 1:
            raise BoundaryInspectionError(
                "competing_writer_refused",
                f"{lease_id} must have exactly one writer",
            )
        if lease.get("reviewer") == writers[0]:
            raise BoundaryInspectionError(
                "self_review_forbidden",
                f"{lease_id} reviewer equals writer {writers[0]!r}",
            )


# ---------------------------------------------------------------------------
# 1. Deliverables, pinned SHA-256 inputs, and repo hygiene
# ---------------------------------------------------------------------------


def test_st01_deliverables_pinned_inputs_and_repo_hygiene() -> None:
    assert DOC_PATH.is_file(), DOC_PATH
    assert PARENT_FIXTURE_PATH.is_file(), PARENT_FIXTURE_PATH
    assert PARENT_VERIFIER_PATH.is_file(), PARENT_VERIFIER_PATH
    assert ST01_FIXTURE_PATH.is_file(), ST01_FIXTURE_PATH
    assert ACCESS_MATRIX_PATH.is_file(), ACCESS_MATRIX_PATH
    assert LOG_SCHEMA_PATH.is_file(), LOG_SCHEMA_PATH

    assert not (ROOT / "db").exists()
    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()

    assert ST01_FIXTURE["work_item"] == "UAD-E19-WP02-T01-ST01"
    assert ST01_FIXTURE["issue_number"] == 1432
    assert ST01_FIXTURE["parent_work_item"] == "UAD-E19-WP02-T01"
    assert ST01_FIXTURE["parent_issue_number"] == 1411
    assert ST01_FIXTURE["deliverables"] == ["docs/architecture/discovery.md"]
    assert ST01_FIXTURE["synthetic_only"] is True
    assert ST01_FIXTURE["contains_real_pii_or_serials"] is False
    assert ST01_FIXTURE["operational_approval_granted"] is False
    assert ST01_FIXTURE["passive_discovery_only"] is True
    assert ST01_FIXTURE["compute_execution_controls_present"] is False

    # Verify all pinned SHA-256 digests match repository files on disk
    for pin in ST01_FIXTURE["pinned_inputs"]:
        target = (ROOT / pin["path"]).resolve()
        assert target.is_file(), pin["path"]
        assert str(target).startswith(str(ROOT)), pin["path"]
        actual = "sha256:" + hashlib.sha256(target.read_bytes()).hexdigest()
        assert actual == pin["sha256"], (pin["path"], actual, pin["sha256"])

    # Verify zero secrets or local home paths in ST01 & parent artifacts
    self_text = Path(__file__).read_text(encoding="utf-8")
    for label, text in (
        ("discovery.md", DOC_TEXT),
        ("inspect_diagram_against_boundary.json", ST01_FIXTURE_TEXT),
        ("test_e19_wp02_st01", self_text),
    ):
        assert LOCAL_HOME_PATH_RE.search(text) is None, label
        for rx, secret_kind in SECRET_PATTERNS:
            assert rx.search(text) is None, (label, secret_kind)


# ---------------------------------------------------------------------------
# 2. Parent T01 verifier parity & ST01 positive boundary inspection
# ---------------------------------------------------------------------------


def test_parent_t01_verifier_and_st01_positive_bundle_pass() -> None:
    assert PARENT.validate_discovery_flow(copy.deepcopy(PARENT_FIXTURE)) == []
    assert PARENT.verify_doc_parity(DOC_TEXT, PARENT_FIXTURE) == []
    assert PARENT.verify_pinned_inputs(ROOT, PARENT_FIXTURE) == []

    sample_walk = PARENT.walk_sample_source_record(
        PARENT_FIXTURE,
        copy.deepcopy(PARENT_FIXTURE["sample_source_record_walk"]),
    )
    assert sample_walk["valid"] is True, sample_walk
    assert sample_walk["visited_hops"] == ["H1", "H2", "H3", "H4", "H5", "H6", "H7", "H8"]

    xt_walk = PARENT.walk_rejected_cross_tenant_read(
        PARENT_FIXTURE,
        copy.deepcopy(PARENT_FIXTURE["rejected_cross_tenant_read_walk"]),
    )
    assert xt_walk["all_rejected"] is True, xt_walk

    validate_st01_bundle(
        DOC_TEXT,
        copy.deepcopy(PARENT_FIXTURE),
        copy.deepcopy(ST01_FIXTURE),
        copy.deepcopy(ACCESS_MATRIX),
    )


def test_diagram_hop_ownership_and_log_schema_regex_alignment() -> None:
    """Confirm every hop matches docs/architecture/discovery.md and log-schema.json."""
    doc_hops = PARENT.parse_markdown_table(DOC_TEXT, "hop-contracts")
    st01_hops = ST01_FIXTURE["diagram_boundary_inspection"]["hop_ownership_contracts"]
    assert len(doc_hops) == len(st01_hops) == 11

    for doc_row, st01_row in zip(doc_hops, st01_hops):
        assert PARENT._strip_md_code(doc_row["Hop ID"]) == st01_row["hop_id"]
        assert PARENT._strip_md_code(doc_row["Controlling Component"]) == st01_row["controlling_component"]
        assert PARENT._strip_md_code(doc_row["Primary Owner"]) == st01_row["primary_owner"]
        assert PARENT._strip_md_code(doc_row["Ownership Status"]) == st01_row["ownership_status"]

    policy = ST01_FIXTURE["bounded_cardinality_and_logging_policy"]
    assert policy["audit_ref_regex"] == LOG_SCHEMA["properties"]["audit_ref"]["pattern"]
    assert policy["single_line_message_regex"] == LOG_SCHEMA["properties"]["message"]["pattern"]
    assert policy["allowed_label_enums"]["component"] == LOG_SCHEMA["properties"]["component"]["enum"]
    assert policy["allowed_label_enums"]["outcome"] == LOG_SCHEMA["properties"]["outcome"]["enum"]
    assert policy["allowed_label_enums"]["error_code"] == LOG_SCHEMA["properties"]["error_code"]["enum"]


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
# 3. Fail-closed negative controls (NC-01..NC-18)
# ---------------------------------------------------------------------------


def _apply_negative_mutation(
    doc_text: str,
    parent_fixture: dict[str, Any],
    st01_fixture: dict[str, Any],
    access_matrix: dict[str, Any],
    mutation: dict[str, Any],
) -> tuple[str, dict[str, Any], dict[str, Any], dict[str, Any]]:
    target = mutation["target"]
    if target == "hop_ownership_contracts":
        hop_id = mutation["hop_id"]
        for hop in st01_fixture["diagram_boundary_inspection"]["hop_ownership_contracts"]:
            if hop["hop_id"] == hop_id:
                hop.update(mutation["patch"])
    elif target == "drop_edge_stage":
        drop = mutation["edge_stage"]
        parent_fixture["edge_checklist"] = [
            row for row in parent_fixture["edge_checklist"] if row["edge_stage"] != drop
        ]
    elif target == "strip_diagram_label":
        doc_text = doc_text.replace(mutation["replace_from"], mutation["replace_to"])
    elif target == "event_labels":
        evt_id = mutation["event_id"]
        for evt in st01_fixture["bounded_cardinality_and_logging_policy"]["positive_inspection_events"]:
            if evt["event_id"] == evt_id:
                if "add_label" in mutation:
                    evt["labels"].update(mutation["add_label"])
                if "patch_labels" in mutation:
                    evt["labels"].update(mutation["patch_labels"])
    elif target == "event_message":
        evt_id = mutation["event_id"]
        for evt in st01_fixture["bounded_cardinality_and_logging_policy"]["positive_inspection_events"]:
            if evt["event_id"] == evt_id:
                evt["message"] = mutation["message"]
    elif target == "event_field":
        evt_id = mutation["event_id"]
        for evt in st01_fixture["bounded_cardinality_and_logging_policy"]["positive_inspection_events"]:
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
    with pytest.raises(BoundaryInspectionError) as exc_info:
        validate_st01_bundle(doc_text, parent_fix, st01_fix, matrix)
    assert exc_info.value.code == control["expected_error_code"], (
        control["case_id"],
        exc_info.value.code,
        exc_info.value.detail,
    )
