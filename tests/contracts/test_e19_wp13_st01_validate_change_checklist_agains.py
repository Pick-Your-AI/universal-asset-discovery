"""Offline stdlib-only ST01 contract tests for UAD-E19-WP13-T01-ST01 (#1443).

Validates ``CONTRIBUTING.md`` and synthetic change checklists against project rules
via ``tests/fixtures/architecture/e19-wp13-st01/validate_change_checklist_agains.json``
and the parent T01 deliverables
(``tests/fixtures/docs/e19-wp13-t01/contribution-workflow.json``,
``tests/contracts/e19_wp13_write_fixture_first_contribution.py``, and
``tests/contracts/test_e19_wp13_write_fixture_first_contribution.py``):

  - Separate checklist fields: ``source_provenance``, ``optional_native_checks``,
    ``hosted_ci_status``, ``independent_review_status``, and
    ``publication_permission`` remain distinct, non-merged checklist fields.
  - Contributors cannot imply approval, native acceptance, or hosted CI pass
    absent exact verifiable evidence, and cannot promote skips or bypass
    ``publish_allowed=false`` / ``operational_approval_granted=false``.
  - Markdown link linting and doc-to-fixture parity across ``CONTRIBUTING.md``
    (including broken relative link, repo-root escape, and local-path checks).
  - Bounded-cardinality labels (aligned to ``ops/observability/log-schema.json``),
    single-line scrubbed messages, and ``auditref://user_data/...`` tokens with
    ``collection_boundary == "user_data_ref_only"``.
  - 4A retention tombstone & legal-hold precedence on a single platform backup
    schedule (``legal_hold > tombstone > expired_ttl > kept``).
  - One-writer boundaries across ``user_data``, ``hardware_catalog``, and
    ``software_catalog`` pinned to ``database/architecture/storage/access_matrix.json``,
    plus single-writer artifact leases with independent reviewers.
  - Fail-closed negative controls (``NC-01``..``NC-31``).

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

DOC_PATH = ROOT / "CONTRIBUTING.md"
PARENT_FIXTURE_PATH = (
    ROOT / "tests" / "fixtures" / "docs" / "e19-wp13-t01" / "contribution-workflow.json"
)
PARENT_VERIFIER_PATH = (
    ROOT / "tests" / "contracts" / "e19_wp13_write_fixture_first_contribution.py"
)
PARENT_TEST_PATH = (
    ROOT / "tests" / "contracts" / "test_e19_wp13_write_fixture_first_contribution.py"
)
ST01_FIXTURE_PATH = (
    ROOT
    / "tests"
    / "fixtures"
    / "architecture"
    / "e19-wp13-st01"
    / "validate_change_checklist_agains.json"
)
OBS_SCHEMA_PATH = ROOT / "schemas" / "observations" / "v1.json"
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"
LOG_SCHEMA_PATH = ROOT / "ops" / "observability" / "log-schema.json"
ACCESS_MATRIX_PATH = ROOT / "database" / "architecture" / "storage" / "access_matrix.json"

UUID_RE = re.compile(
    r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b"
)
LOCAL_HOME_PATH_RE = re.compile(
    r"(?i)(?:/Users/[A-Za-z0-9._-]+/|/home/[A-Za-z0-9._-]+/|C:\\\\?Users\\\\?[A-Za-z0-9._-]+\\\\?)"
)
SECRET_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"), "private_key_block"),
    (re.compile(r"AKIA[0-9A-Z]{16}"), "aws_access_key"),
    (re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"), "github_token"),
    (re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}"), "slack_token"),
    (re.compile(r"sk[-_]live_[A-Za-z0-9]{10,}"), "stripe_live_key"),
    (re.compile(r"AIza[0-9A-Za-z_-]{20,}"), "google_api_key"),
    (re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"), "jwt"),
)
REQUIRED_COLLECTIONS = ("user_data", "hardware_catalog", "software_catalog")


def _load_module(mod_name: str, path: Path) -> Any:
    """Load a module from path with a unique sys.modules key registered before exec_module."""
    existing = sys.modules.get(mod_name)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(mod_name, path)
    assert spec is not None and spec.loader is not None, path
    mod = importlib.util.module_from_spec(spec)
    sys.modules[mod_name] = mod
    spec.loader.exec_module(mod)
    return mod


PARENT_VERIFIER = _load_module("uad_e19_wp13_st01_parent_verifier", PARENT_VERIFIER_PATH)
PARENT_TESTS = _load_module("uad_e19_wp13_st01_parent_tests", PARENT_TEST_PATH)

DOC_TEXT = DOC_PATH.read_text(encoding="utf-8")
PARENT_FIXTURE = json.loads(PARENT_FIXTURE_PATH.read_text(encoding="utf-8"))
ST01_FIXTURE_TEXT = ST01_FIXTURE_PATH.read_text(encoding="utf-8")
ST01_FIXTURE = json.loads(ST01_FIXTURE_TEXT)
OBS_SCHEMA = json.loads(OBS_SCHEMA_PATH.read_text(encoding="utf-8"))
THREE_COLLECTIONS_TEXT = THREE_COLLECTIONS_PATH.read_text(encoding="utf-8")
LOG_SCHEMA = json.loads(LOG_SCHEMA_PATH.read_text(encoding="utf-8"))
ACCESS_MATRIX = json.loads(ACCESS_MATRIX_PATH.read_text(encoding="utf-8"))


class ChecklistValidationError(ValueError):
    """Fail-closed validation error carrying a machine-checkable disposition code."""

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


def _map_parent_violation_code(violation: str) -> str:
    """Map parent verifier violation strings to normalized ST01 fail-closed error codes."""
    prefix = violation.split(":", 1)[0]
    known = {
        "missing_separate_checklist_field",
        "implied_approval_rejected",
        "implied_native_acceptance_rejected",
        "implied_hosted_pass_rejected",
        "unrecorded_or_promoted_skip",
        "mutable_source_provenance_pin",
        "publication_permission_bypass",
        "sensitive_or_local_path_leak",
        "architecture_boundary_violation",
        "protected_path_modified",
    }
    if prefix in known:
        return prefix
    if prefix == "tested_commit_sha_mismatch":
        return "mutable_source_provenance_pin"
    if prefix in {"source_bytes_published_forbidden", "invalid_source_rights"}:
        return "architecture_boundary_violation"
    return prefix


def _validate_single_checklist_entry(
    entry: dict[str, Any],
    required_separate: tuple[str, ...],
    distinct_governance: tuple[str, ...],
) -> None:
    """Validate one replay checklist item via parent verifier and ST01 separate-field invariants."""
    replay_id = entry.get("replay_id", "<unknown>")
    checklist = entry.get("checklist")
    if not isinstance(checklist, dict) or not checklist:
        raise ChecklistValidationError(
            "missing_separate_checklist_field",
            f"{replay_id}: checklist payload missing or empty",
        )

    for field in required_separate:
        if field not in checklist or checklist[field] is None:
            raise ChecklistValidationError(
                "missing_separate_checklist_field",
                f"{replay_id}: missing separate checklist field {field!r}",
            )

    # Ensure governance fields are distinct top-level dicts and not collapsed into one object
    gov_objects = [checklist[f] for f in distinct_governance]
    if not all(isinstance(obj, dict) and obj for obj in gov_objects):
        raise ChecklistValidationError(
            "missing_separate_checklist_field",
            f"{replay_id}: governance fields must remain separate non-empty objects",
        )
    if len({id(obj) for obj in gov_objects}) != len(gov_objects):
        raise ChecklistValidationError(
            "missing_separate_checklist_field",
            f"{replay_id}: governance fields share object identity",
        )

    violations = PARENT_VERIFIER.validate_change_checklist(
        checklist,
        actual_head_sha=checklist.get("tested_commit_sha"),
    )
    if violations:
        raise ChecklistValidationError(
            _map_parent_violation_code(violations[0]),
            f"{replay_id}: {violations[0]}",
        )


def validate_st01_bundle(
    doc_text: str,
    parent_fixture: dict[str, Any],
    st01_fixture: dict[str, Any],
    access_matrix: dict[str, Any],
) -> None:
    """Validate the ST01 change checklist & E19 boundary verification bundle end-to-end."""
    # 1. Synthetic-only and passive-only baseline guards
    if (
        st01_fixture.get("synthetic_only") is not True
        or st01_fixture.get("contains_real_pii_or_serials") is not False
        or st01_fixture.get("operational_approval_granted") is not False
        or st01_fixture.get("passive_discovery_only") is not True
        or st01_fixture.get("compute_execution_controls_present") is not False
    ):
        raise ChecklistValidationError(
            "non_synthetic_or_approval_violation",
            "ST01 fixture must remain synthetic-only, passive-only, and unapproved for prod",
        )

    # 2. CONTRIBUTING.md parity & markdown link lint
    parity_violations = PARENT_VERIFIER.verify_doc_parity(doc_text, parent_fixture)
    if parity_violations:
        raise ChecklistValidationError(
            "doc_parity_mismatch",
            f"CONTRIBUTING.md parity failed: {parity_violations[0]}",
        )

    link_violations = PARENT_VERIFIER.verify_markdown_links(doc_text, DOC_PATH, ROOT)
    if link_violations:
        raise ChecklistValidationError(
            "markdown_link_lint_failed",
            f"CONTRIBUTING.md link lint failed: {link_violations[0]}",
        )

    # 3. Separate checklist fields & synthetic review checklist replay
    contract = st01_fixture["checklist_validation_contract"]
    if tuple(contract.get("three_collections", ())) != REQUIRED_COLLECTIONS:
        raise ChecklistValidationError(
            "three_collections_mismatch",
            f"unexpected collections {contract.get('three_collections')!r}",
        )

    required_separate = tuple(contract["required_separate_fields"])
    distinct_governance = tuple(contract["distinct_governance_fields"])

    # Verify doc table change-checklist-fields marks every required field separate_required=true
    doc_fields = {
        PARENT_VERIFIER._strip_md(row["Field"]): row
        for row in PARENT_VERIFIER.parse_markdown_table(doc_text, "change-checklist-fields")
    }
    for field in required_separate:
        row = doc_fields.get(field)
        if row is None or PARENT_VERIFIER._strip_md(row["Separate Required"]).lower() != "true":
            raise ChecklistValidationError(
                "missing_separate_checklist_field",
                f"CONTRIBUTING.md table missing separate field {field!r}",
            )

    doc_codes = {
        PARENT_VERIFIER._strip_md(row["Rejection Code"])
        for row in PARENT_VERIFIER.parse_markdown_table(doc_text, "checklist-rejection-rules")
    }
    if not set(contract["expected_rejection_codes"]).issubset(doc_codes):
        raise ChecklistValidationError(
            "doc_parity_mismatch",
            "CONTRIBUTING.md missing expected rejection codes",
        )

    # Validate parent synthetic_checklist_example + all ST01 replay checklists
    _validate_single_checklist_entry(
        {
            "replay_id": "PARENT-SYNTHETIC-CHECKLIST-EXAMPLE",
            "checklist": parent_fixture["synthetic_checklist_example"],
        },
        required_separate,
        distinct_governance,
    )
    replays = contract.get("replay_checklists", [])
    if not replays:
        raise ChecklistValidationError(
            "missing_replay_checklists",
            "checklist_validation_contract.replay_checklists cannot be empty",
        )
    for replay in replays:
        _validate_single_checklist_entry(replay, required_separate, distinct_governance)

    # 4. Bounded-cardinality labels, single-line scrubbed messages, and auditref://user_data/...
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
                raise ChecklistValidationError(
                    "unbounded_label_cardinality",
                    f"{evt_id} uses forbidden/unbounded label key {key!r}",
                )
            if key in allowed_enums and val not in allowed_enums[key]:
                raise ChecklistValidationError(
                    "undeclared_label_value",
                    f"{evt_id} label {key}={val!r} outside bounded enum",
                )
        if set(labels.keys()) != allowed_label_keys:
            raise ChecklistValidationError(
                "unbounded_label_cardinality",
                f"{evt_id} label key set mismatch",
            )

        msg = evt.get("message", "")
        if not line_re.fullmatch(msg):
            raise ChecklistValidationError(
                "multiline_or_unscrubbed_message",
                f"{evt_id} message violates single-line scrubbed regex",
            )
        if UUID_RE.search(msg) or LOCAL_HOME_PATH_RE.search(msg):
            raise ChecklistValidationError(
                "multiline_or_unscrubbed_message",
                f"{evt_id} message leaks raw UUID or local path",
            )
        for marker in forbidden_markers:
            if marker in msg:
                raise ChecklistValidationError(
                    "multiline_or_unscrubbed_message",
                    f"{evt_id} message leaks forbidden marker {marker!r}",
                )
        for rx, secret_label in SECRET_PATTERNS:
            if rx.search(msg):
                raise ChecklistValidationError(
                    "multiline_or_unscrubbed_message",
                    f"{evt_id} message leaks secret pattern {secret_label}",
                )

        audit_ref = evt.get("audit_ref")
        boundary = evt.get("collection_boundary")
        if audit_ref is not None:
            if not isinstance(audit_ref, str) or ".." in audit_ref or not audit_ref_re.fullmatch(audit_ref):
                raise ChecklistValidationError(
                    "invalid_audit_ref",
                    f"{evt_id} invalid audit_ref {audit_ref!r}",
                )
            if boundary != "user_data_ref_only":
                raise ChecklistValidationError(
                    "collection_boundary_mismatch",
                    f"{evt_id} collection_boundary {boundary!r} != 'user_data_ref_only'",
                )

    # 5. 4A retention tombstone & legal-hold precedence
    four_a = st01_fixture["four_a_retention_tombstone_precedence"]
    if four_a.get("backup_schedule_mode") != "single_platform_schedule":
        raise ChecklistValidationError(
            "per_tenant_backup_schedule_forbidden",
            "4A requires single_platform_schedule",
        )
    if four_a.get("per_tenant_backup_schedules_allowed") is not False:
        raise ChecklistValidationError(
            "per_tenant_backup_schedule_forbidden",
            "per_tenant_backup_schedules_allowed must be False",
        )
    if four_a.get("tombstone_storage_schema") != "user_data":
        raise ChecklistValidationError(
            "tombstone_schema_violation",
            "tombstones must remain in user_data",
        )
    if tuple(four_a.get("covered_schemas", ())) != REQUIRED_COLLECTIONS:
        raise ChecklistValidationError(
            "three_collections_mismatch",
            "4A backup coverage must match three collections",
        )

    for rec in four_a.get("reconciliation_records", []):
        computed = _reconcile_4a_record(rec)
        expected = rec.get("expected_disposition")
        if computed != expected:
            if rec.get("active_legal_hold") is True and expected != "held":
                raise ChecklistValidationError(
                    "legal_hold_precedence_violated",
                    f"{rec.get('record_id')} legal hold overridden by {expected!r}",
                )
            if rec.get("tombstoned") is True and expected == "kept":
                raise ChecklistValidationError(
                    "tombstone_resurrection_forbidden",
                    f"{rec.get('record_id')} tombstoned record resurrected as kept",
                )
            raise ChecklistValidationError(
                "four_a_reconciliation_mismatch",
                f"{rec.get('record_id')} computed {computed!r} != {expected!r}",
            )

    # 6. One-writer boundaries (schemas, access matrix roles, and artifact leases)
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
            raise ChecklistValidationError(
                "competing_writer_refused",
                f"{schema_name} must have exactly one writer, got {writers!r}",
            )
        writer_role = writers[0]
        if writer_role != expected_schema_writer.get(schema_name):
            raise ChecklistValidationError(
                "catalog_writer_boundary_violation",
                f"{schema_name} writer {writer_role!r} violates one-writer schema boundary",
            )
        role_grants = grants.get(writer_role, {})
        for tbl in writer_spec.get("allowed_tables", []):
            if tbl not in role_grants:
                raise ChecklistValidationError(
                    "missing_writer_grant",
                    f"{writer_role} missing grant on {tbl}",
                )
        for granted_tbl in role_grants:
            if not granted_tbl.startswith(f"{schema_name}."):
                raise ChecklistValidationError(
                    "cross_schema_writer_violation",
                    f"{writer_role} granted write outside {schema_name}: {granted_tbl}",
                )

    for ro_role in ow["read_only_roles"]:
        for tbl, ops in grants.get(ro_role, {}).items():
            write_ops = [op for op in ops if op != "SELECT"]
            if write_ops:
                raise ChecklistValidationError(
                    "reader_write_violation",
                    f"read-only role {ro_role} granted {write_ops!r} on {tbl}",
                )

    seen_artifacts: set[str] = set()
    for lease in ow["artifact_writer_leases"]:
        lease_id = lease.get("lease_id", "<unknown>")
        artifact = lease.get("artifact_path", "")
        if artifact in seen_artifacts:
            raise ChecklistValidationError(
                "overlapping_artifact_scope",
                f"duplicate lease on {artifact}",
            )
        seen_artifacts.add(artifact)
        writers = lease.get("assigned_writers", [])
        if len(writers) != 1:
            raise ChecklistValidationError(
                "competing_writer_refused",
                f"{lease_id} must have exactly one writer",
            )
        if lease.get("reviewer") == writers[0]:
            raise ChecklistValidationError(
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
    assert PARENT_TEST_PATH.is_file(), PARENT_TEST_PATH
    assert ST01_FIXTURE_PATH.is_file(), ST01_FIXTURE_PATH
    assert OBS_SCHEMA_PATH.is_file(), OBS_SCHEMA_PATH
    assert THREE_COLLECTIONS_PATH.is_file(), THREE_COLLECTIONS_PATH
    assert LOG_SCHEMA_PATH.is_file(), LOG_SCHEMA_PATH
    assert ACCESS_MATRIX_PATH.is_file(), ACCESS_MATRIX_PATH

    assert not (ROOT / "db").exists()
    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()

    assert ST01_FIXTURE["work_item"] == "UAD-E19-WP13-T01-ST01"
    assert ST01_FIXTURE["issue_number"] == 1443
    assert ST01_FIXTURE["parent_work_item"] == "UAD-E19-WP13-T01"
    assert ST01_FIXTURE["parent_issue_number"] == 1422
    assert ST01_FIXTURE["epic_work_item"] == "UAD-E19-WP13"
    assert ST01_FIXTURE["epic_issue_number"] == 1400
    assert ST01_FIXTURE["deliverables"] == ["CONTRIBUTING.md"]
    assert ST01_FIXTURE["synthetic_only"] is True
    assert ST01_FIXTURE["contains_real_pii_or_serials"] is False
    assert ST01_FIXTURE["operational_approval_granted"] is False
    assert ST01_FIXTURE["passive_discovery_only"] is True
    assert ST01_FIXTURE["compute_execution_controls_present"] is False

    for pin in ST01_FIXTURE["pinned_inputs"]:
        target = (ROOT / pin["path"]).resolve()
        assert target.is_file(), pin["path"]
        assert str(target).startswith(str(ROOT)), pin["path"]
        actual = "sha256:" + hashlib.sha256(target.read_bytes()).hexdigest()
        assert actual == pin["sha256"], (pin["path"], actual, pin["sha256"])

    self_text = Path(__file__).read_text(encoding="utf-8")
    for label, text in (
        ("CONTRIBUTING.md", DOC_TEXT),
        ("validate_change_checklist_agains.json", ST01_FIXTURE_TEXT),
        ("test_e19_wp13_st01", self_text),
    ):
        assert LOCAL_HOME_PATH_RE.search(text) is None, label
        for rx, secret_kind in SECRET_PATTERNS:
            assert rx.search(text) is None, (label, secret_kind)


# ---------------------------------------------------------------------------
# 2. Parent T01 parity, markdown link lint, and log/schema alignment
# ---------------------------------------------------------------------------


def test_parent_t01_parity_markdown_links_and_log_schema_alignment() -> None:
    PARENT_TESTS.test_contributing_doc_matches_fixture_and_pinned_inputs()
    PARENT_TESTS.test_all_markdown_links_in_contributing_resolve_inside_repo()
    PARENT_TESTS.test_markdown_link_lint_rejects_broken_escape_and_local_path()
    PARENT_TESTS.test_synthetic_checklist_example_passes_and_keeps_fields_separate()

    for col in REQUIRED_COLLECTIONS:
        assert col in THREE_COLLECTIONS_TEXT

    obs_required = set(OBS_SCHEMA.get("required", []))
    for field in ("source_id", "source_record_id", "observed_at", "ingested_at", "schema_version"):
        assert field in obs_required

    policy = ST01_FIXTURE["bounded_cardinality_and_logging_policy"]
    assert policy["audit_ref_regex"] == LOG_SCHEMA["properties"]["audit_ref"]["pattern"]
    assert policy["single_line_message_regex"] == LOG_SCHEMA["properties"]["message"]["pattern"]
    assert policy["allowed_label_enums"]["component"] == LOG_SCHEMA["properties"]["component"]["enum"]
    assert policy["allowed_label_enums"]["outcome"] == LOG_SCHEMA["properties"]["outcome"]["enum"]
    assert policy["allowed_label_enums"]["error_code"] == LOG_SCHEMA["properties"]["error_code"]["enum"]
    assert (
        policy["allowed_label_enums"]["source_namespace"]
        == LOG_SCHEMA["$defs"]["bounded_context"]["properties"]["source_namespace"]["enum"]
    )
    assert (
        policy["allowed_label_enums"]["environment"]
        == LOG_SCHEMA["$defs"]["bounded_context"]["properties"]["environment"]["enum"]
    )


def test_st01_positive_bundle_passes() -> None:
    validate_st01_bundle(
        DOC_TEXT,
        copy.deepcopy(PARENT_FIXTURE),
        copy.deepcopy(ST01_FIXTURE),
        copy.deepcopy(ACCESS_MATRIX),
    )


@pytest.mark.parametrize(
    "case",
    ST01_FIXTURE["positive_controls"],
    ids=[c["case_id"] for c in ST01_FIXTURE["positive_controls"]],
)
def test_st01_positive_controls_pass(case: dict[str, Any]) -> None:
    assert case["case_id"] and case["description"]
    validate_st01_bundle(
        DOC_TEXT,
        copy.deepcopy(PARENT_FIXTURE),
        copy.deepcopy(ST01_FIXTURE),
        copy.deepcopy(ACCESS_MATRIX),
    )


def test_st01_replay_checklists_reject_secret_local_path_and_catalog_serial_leaks() -> None:
    base = copy.deepcopy(
        ST01_FIXTURE["checklist_validation_contract"]["replay_checklists"][0]["checklist"]
    )

    secret_leak = copy.deepcopy(base)
    secret_leak["notes"] = "AKIA" + "0123456789ABCDEF"
    assert "sensitive_or_local_path_leak:secret_pattern" in PARENT_VERIFIER.validate_change_checklist(
        secret_leak,
        actual_head_sha=secret_leak["tested_commit_sha"],
    )

    local_path_leak = copy.deepcopy(base)
    local_path_leak["notes"] = "/" + "Users/realperson/worktree"
    assert any(
        item.startswith("sensitive_or_local_path_leak:local_home_path:")
        for item in PARENT_VERIFIER.validate_change_checklist(
            local_path_leak,
            actual_head_sha=local_path_leak["tested_commit_sha"],
        )
    )

    catalog_serial_leak = copy.deepcopy(base)
    catalog_serial_leak["catalog_payload_sample"] = {
        "hardware_catalog": {"serial_number": "SYNTH-001"}
    }
    assert (
        "architecture_boundary_violation:forbidden_catalog_key:hardware_catalog.serial_number"
        in PARENT_VERIFIER.validate_change_checklist(
            catalog_serial_leak,
            actual_head_sha=catalog_serial_leak["tested_commit_sha"],
        )
    )


# ---------------------------------------------------------------------------
# 3. Fail-closed negative controls (NC-01..NC-31)
# ---------------------------------------------------------------------------


def _apply_negative_mutation(
    doc_text: str,
    parent_fixture: dict[str, Any],
    st01_fixture: dict[str, Any],
    access_matrix: dict[str, Any],
    mutation: dict[str, Any],
) -> tuple[str, dict[str, Any], dict[str, Any], dict[str, Any]]:
    target = mutation["target"]
    if target == "st01_top_level":
        st01_fixture.update(mutation["patch"])
    elif target == "doc_append":
        doc_text = doc_text + mutation["text"]
    elif target == "checklist_delete_field":
        replay_id = mutation["replay_id"]
        for entry in st01_fixture["checklist_validation_contract"]["replay_checklists"]:
            if entry["replay_id"] == replay_id:
                del entry["checklist"][mutation["field"]]
    elif target == "checklist_nested_patch":
        replay_id = mutation["replay_id"]
        section = mutation["section"]
        for entry in st01_fixture["checklist_validation_contract"]["replay_checklists"]:
            if entry["replay_id"] == replay_id:
                entry["checklist"][section].update(mutation["patch"])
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
    with pytest.raises(ChecklistValidationError) as exc_info:
        validate_st01_bundle(doc_text, parent_fix, st01_fix, matrix)
    assert exc_info.value.code == control["expected_error_code"], (
        control["case_id"],
        exc_info.value.code,
        exc_info.value.detail,
    )
