"""Offline stdlib-only ST01 contract tests for UAD-E19-WP18-T01-ST01 (#1448).

Verifies stop behavior examples and golden outputs in
``docs/agents/prompts/subtask.md`` and ``tests/fixtures/agents/e19-wp18-subtask.json``
against ``tests/fixtures/agents/e19-wp18-st01/validate_stop_behavior_examples.json``
and the parent T01 verifier (``tests/contracts/e19_wp18_draft_focused_independently_runn.py``):

  - Models ``fixture_not_found`` and ``insufficient_permission`` without
    replacing missing data (``missing_data_replaced == False``) and with zero
    fallback external access (``fallback_external_access == False``).
  - Verifies exact machine-readable ``reason`` and ``exact_error`` across
    read-only verifier and owned fixture writer roles, including parent-file
    write refusals and out-of-scope write refusals.
  - Verifies golden output parity for ``success``, ``skip``,
    ``refusal_fixture_not_found``, and ``refusal_insufficient_permission``.
  - Enforces bounded-cardinality labels (aligned to
    ``ops/observability/log-schema.json``), single-line scrubbed messages, and
    ``auditref://user_data/...`` tokens with
    ``collection_boundary == "user_data_ref_only"``.
  - Enforces three-collection isolation (``user_data``, ``hardware_catalog``,
    ``software_catalog``), source payload lineage, explicit unverified fields,
    and passive-only / separate compute opt-in boundaries.
  - Enforces 4A retention tombstone & legal-hold precedence on a single platform
    backup schedule (``legal_hold > tombstone > expired_ttl > kept``).
  - Enforces one-writer boundaries across PostgreSQL schemas (pinned to
    ``database/architecture/storage/access_matrix.json``) and disjoint artifact
    writer leases with independent reviewers.
  - Exercises fail-closed negative controls (``NC-01``..``NC-25``).

100% offline, Python 3.12+ stdlib + pytest only, synthetic fixtures only.
"""
from __future__ import annotations

import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import shutil
import sys
import tempfile
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing"

DOC_PATH = ROOT / "docs" / "agents" / "prompts" / "subtask.md"
PARENT_FIXTURE_PATH = ROOT / "tests" / "fixtures" / "agents" / "e19-wp18-subtask.json"
PARENT_VERIFIER_PATH = ROOT / "tests" / "contracts" / "e19_wp18_draft_focused_independently_runn.py"
PARENT_TEST_PATH = ROOT / "tests" / "contracts" / "test_e19_wp18_draft_focused_independently_runn.py"
ST01_FIXTURE_PATH = (
    ROOT
    / "tests"
    / "fixtures"
    / "agents"
    / "e19-wp18-st01"
    / "validate_stop_behavior_examples.json"
)
LOG_SCHEMA_PATH = ROOT / "ops" / "observability" / "log-schema.json"
ACCESS_MATRIX_PATH = ROOT / "database" / "architecture" / "storage" / "access_matrix.json"
OBS_SCHEMA_PATH = ROOT / "schemas" / "observations" / "v1.json"
DUAL_SOURCE_PATH = ROOT / "tests" / "fixtures" / "observations" / "dual-source.json"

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


VERIFIER = _load_module("uad_e19_wp18_st01_parent_verifier", PARENT_VERIFIER_PATH)
PARENT_TESTS = _load_module("uad_e19_wp18_st01_parent_tests", PARENT_TEST_PATH)

DOC_TEXT = DOC_PATH.read_text(encoding="utf-8")
PARENT_FIXTURE_TEXT = PARENT_FIXTURE_PATH.read_text(encoding="utf-8")
PARENT_FIXTURE = json.loads(PARENT_FIXTURE_TEXT)
ST01_FIXTURE_TEXT = ST01_FIXTURE_PATH.read_text(encoding="utf-8")
ST01_FIXTURE = json.loads(ST01_FIXTURE_TEXT)
LOG_SCHEMA = json.loads(LOG_SCHEMA_PATH.read_text(encoding="utf-8"))
ACCESS_MATRIX = json.loads(ACCESS_MATRIX_PATH.read_text(encoding="utf-8"))
OBS_SCHEMA = json.loads(OBS_SCHEMA_PATH.read_text(encoding="utf-8"))
DUAL_SOURCE = json.loads(DUAL_SOURCE_PATH.read_text(encoding="utf-8"))


class StopBehaviorValidationError(AssertionError):
    """Fail-closed validation error carrying a deterministic error code."""

    def __init__(self, code: str, detail: str) -> None:
        super().__init__(f"{code}: {detail}")
        self.code = code
        self.detail = detail


def _reconcile_4a_record(record: dict[str, Any]) -> str:
    """Apply 4A retention precedence: legal_hold > tombstone > expired_ttl > kept."""
    if record.get("active_legal_hold") is True:
        return "held"
    if record.get("tombstoned") is True:
        return "removed"
    if record.get("expired_ttl") is True:
        return "removed"
    return "kept"


def _run_stop_scenario(
    parent_fixture: dict[str, Any],
    scenario: dict[str, Any],
    scratch_root: Path,
) -> dict[str, Any]:
    """Execute one ST01 stop scenario offline via the parent T01 verifier."""
    fs_mode = scenario["fs_mode"]
    exec_root = ROOT
    if fs_mode != "repo_root":
        exec_root = scratch_root / scenario["scenario_id"]
        exec_root.mkdir(parents=True, exist_ok=True)
        if fs_mode == "missing_dual_source":
            schema_dst = exec_root / "schemas" / "observations" / "v1.json"
            schema_dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(OBS_SCHEMA_PATH, schema_dst)
        elif fs_mode == "missing_all_fixtures":
            pass
        elif fs_mode == "tampered_schema":
            schema_dst = exec_root / "schemas" / "observations" / "v1.json"
            schema_dst.parent.mkdir(parents=True, exist_ok=True)
            schema_dst.write_text('{"tampered": true}\n', encoding="utf-8")
        else:
            raise StopBehaviorValidationError("unsupported_fs_mode", f"unknown fs_mode {fs_mode!r}")

    subtask = parent_fixture["subtask_examples"][scenario["subtask_key"]]
    roles_by_id = {role["role_id"]: role for role in parent_fixture["roles"]}
    role = roles_by_id[scenario["role_id"]]
    parent_files = set(parent_fixture["parent_protected_files"])

    return VERIFIER.execute_subtask(
        exec_root,
        subtask,
        role,
        parent_files,
        requested_write_path=scenario.get("requested_write_path"),
        optional_emulator_check=scenario.get("optional_emulator_check"),
        optional_emulator_available=bool(scenario.get("optional_emulator_available", False)),
        requested_fallback_url=scenario.get("requested_fallback_url"),
    )


def _validate_stop_behavior_contract(
    doc_text: str,
    parent_fixture: dict[str, Any],
    st01_fixture: dict[str, Any],
) -> None:
    """Validate doc parity, stop behavior execution, and golden outputs."""
    contract = st01_fixture["stop_behavior_contract"]
    heading = contract["doc_section_heading"]
    if heading not in doc_text:
        raise StopBehaviorValidationError(
            "missing_stop_behavior_doc_section",
            f"docs/agents/prompts/subtask.md lacks {heading!r}",
        )

    doc_errors = VERIFIER.verify_doc_parity(doc_text, parent_fixture)
    if doc_errors:
        if any("golden_outcomes" in err for err in doc_errors):
            raise StopBehaviorValidationError("golden_output_mismatch", "; ".join(doc_errors))
        raise StopBehaviorValidationError("doc_parity_mismatch", "; ".join(doc_errors))

    stop_ids = [s["stop_id"] for s in parent_fixture["stop_behaviors"]]
    if stop_ids != contract["required_stop_ids"]:
        raise StopBehaviorValidationError(
            "stop_behavior_table_mismatch",
            f"stop_ids {stop_ids!r} != {contract['required_stop_ids']!r}",
        )
    for stop in parent_fixture["stop_behaviors"]:
        if stop.get("missing_data_replaced") is not False:
            raise StopBehaviorValidationError(
                "missing_data_replacement_forbidden",
                f"{stop['stop_id']} must not replace missing data",
            )
        if stop.get("fallback_external_access") is not False:
            raise StopBehaviorValidationError(
                "fallback_external_access_forbidden",
                f"{stop['stop_id']} must not allow fallback external access",
            )

    golden_keys = list(parent_fixture["golden_outputs"].keys())
    if golden_keys != contract["golden_output_states"]:
        raise StopBehaviorValidationError(
            "golden_output_mismatch",
            f"golden keys {golden_keys!r} != {contract['golden_output_states']!r}",
        )
    for gname, gval in parent_fixture["golden_outputs"].items():
        if gval.get("missing_data_replaced") is not False or gval.get("fallback_external_access") is not False:
            raise StopBehaviorValidationError(
                "golden_output_mismatch",
                f"golden_outputs[{gname!r}] violated zero-replacement / zero-fallback",
            )
        if gval.get("parent_files_written") != []:
            raise StopBehaviorValidationError(
                "parent_write_forbidden",
                f"golden_outputs[{gname!r}] wrote parent files",
            )

    with tempfile.TemporaryDirectory() as tmp_dir:
        scratch_root = Path(tmp_dir)
        for scenario in contract["stop_scenarios"]:
            sid = scenario["scenario_id"]
            expected = scenario["expected"]
            if expected.get("missing_data_replaced") is not False:
                raise StopBehaviorValidationError(
                    "missing_data_replacement_forbidden",
                    f"{sid} expected.missing_data_replaced must be False",
                )
            if expected.get("fallback_external_access") is not False:
                raise StopBehaviorValidationError(
                    "fallback_external_access_forbidden",
                    f"{sid} expected.fallback_external_access must be False",
                )
            if expected.get("parent_files_written") != []:
                raise StopBehaviorValidationError(
                    "parent_write_forbidden",
                    f"{sid} expected.parent_files_written must be []",
                )

            actual = _run_stop_scenario(parent_fixture, scenario, scratch_root)
            for field, exp_val in expected.items():
                if actual.get(field) != exp_val:
                    raise StopBehaviorValidationError(
                        "stop_behavior_outcome_mismatch",
                        f"{sid}.{field} expected {exp_val!r}, got {actual.get(field)!r}",
                    )

            gkey = scenario.get("golden_output_key")
            if gkey is not None and actual != parent_fixture["golden_outputs"][gkey]:
                raise StopBehaviorValidationError(
                    "golden_output_mismatch",
                    f"{sid} runtime output diverged from golden_outputs[{gkey!r}]",
                )


def _validate_three_collections_and_passive_boundary(st01_fixture: dict[str, Any]) -> None:
    """Validate user_data vs catalog boundaries and passive-only constraints."""
    tc = st01_fixture["three_collections_and_passive_boundary"]
    if tuple(tc.get("required_collections", ())) != REQUIRED_COLLECTIONS:
        raise StopBehaviorValidationError(
            "three_collections_mismatch",
            f"unexpected collections {tc.get('required_collections')!r}",
        )
    if tc.get("passive_discovery_only") is not True or tc.get("compute_opt_in_default") is not False:
        raise StopBehaviorValidationError(
            "compute_opt_in_required",
            "passive_discovery_only must be True and compute_opt_in_default must be False",
        )

    sample = tc["sample_observation"]
    if not (set(OBS_SCHEMA["required"]) <= set(sample.keys())):
        raise StopBehaviorValidationError(
            "observation_schema_mismatch",
            "sample_observation missing required v1 schema fields",
        )
    if sample.get("catalog_id") is not None or sample.get("match_confidence") is not None:
        raise StopBehaviorValidationError(
            "unverified_field_fabricated",
            "unmatched sample_observation must keep catalog_id and match_confidence null",
        )

    ok = VERIFIER.validate_collection_and_compute_boundary("user_data", sample, compute_opt_in=False)
    if ok != {"disposition": "accepted", "reason": "ok", "target_collection": "user_data"}:
        raise StopBehaviorValidationError(
            "three_collections_mismatch",
            f"user_data passive boundary check failed: {ok!r}",
        )

    for catalog in ("hardware_catalog", "software_catalog"):
        leak = VERIFIER.validate_collection_and_compute_boundary(catalog, sample, compute_opt_in=False)
        if leak.get("disposition") != "refused" or leak.get("reason") != "catalog_unit_leak_refused":
            raise StopBehaviorValidationError(
                "catalog_unit_leak_allowed",
                f"{catalog} did not refuse unit-key payload",
            )


def _validate_bounded_cardinality_and_logging(st01_fixture: dict[str, Any]) -> None:
    """Validate bounded-cardinality labels, single-line scrubbed messages, and audit_ref."""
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
                raise StopBehaviorValidationError(
                    "unbounded_label_cardinality",
                    f"{evt_id} uses forbidden/unbounded label key {key!r}",
                )
            if key in allowed_enums and val not in allowed_enums[key]:
                raise StopBehaviorValidationError(
                    "undeclared_label_value",
                    f"{evt_id} label {key}={val!r} outside bounded enum",
                )
        if set(labels.keys()) != allowed_label_keys:
            raise StopBehaviorValidationError(
                "unbounded_label_cardinality",
                f"{evt_id} label key set mismatch",
            )

        msg = evt.get("message", "")
        if not line_re.fullmatch(msg):
            raise StopBehaviorValidationError(
                "multiline_or_unscrubbed_message",
                f"{evt_id} message violates single-line scrubbed regex",
            )
        if UUID_RE.search(msg) or LOCAL_HOME_PATH_RE.search(msg):
            raise StopBehaviorValidationError(
                "multiline_or_unscrubbed_message",
                f"{evt_id} message leaks raw UUID or local path",
            )
        for marker in forbidden_markers:
            if marker in msg:
                raise StopBehaviorValidationError(
                    "multiline_or_unscrubbed_message",
                    f"{evt_id} message leaks forbidden marker {marker!r}",
                )
        for rx, secret_label in SECRET_PATTERNS:
            if rx.search(msg):
                raise StopBehaviorValidationError(
                    "multiline_or_unscrubbed_message",
                    f"{evt_id} message leaks secret pattern {secret_label}",
                )

        audit_ref = evt.get("audit_ref")
        boundary = evt.get("collection_boundary")
        if not isinstance(audit_ref, str) or ".." in audit_ref or not audit_ref_re.fullmatch(audit_ref):
            raise StopBehaviorValidationError(
                "invalid_audit_ref",
                f"{evt_id} invalid audit_ref {audit_ref!r}",
            )
        if boundary != "user_data_ref_only":
            raise StopBehaviorValidationError(
                "collection_boundary_mismatch",
                f"{evt_id} collection_boundary {boundary!r} != 'user_data_ref_only'",
            )


def _validate_four_a_and_one_writer_boundaries(
    st01_fixture: dict[str, Any],
    access_matrix: dict[str, Any],
) -> None:
    """Validate 4A tombstone/legal-hold precedence and one-writer schema/lease boundaries."""
    four_a = st01_fixture["four_a_retention_tombstone_precedence"]
    if four_a.get("backup_schedule_mode") != "single_platform_schedule":
        raise StopBehaviorValidationError(
            "per_tenant_backup_schedule_forbidden",
            "4A requires single_platform_schedule",
        )
    if four_a.get("per_tenant_backup_schedules_allowed") is not False:
        raise StopBehaviorValidationError(
            "per_tenant_backup_schedule_forbidden",
            "per_tenant_backup_schedules_allowed must be False",
        )
    if four_a.get("tombstone_storage_schema") != "user_data":
        raise StopBehaviorValidationError(
            "tombstone_schema_violation",
            "tombstones must remain in user_data",
        )
    if tuple(four_a.get("covered_schemas", ())) != REQUIRED_COLLECTIONS:
        raise StopBehaviorValidationError(
            "three_collections_mismatch",
            "4A backup coverage must match three collections",
        )

    for rec in four_a.get("reconciliation_records", []):
        computed = _reconcile_4a_record(rec)
        expected = rec.get("expected_disposition")
        if computed != expected:
            if rec.get("active_legal_hold") is True and expected != "held":
                raise StopBehaviorValidationError(
                    "legal_hold_precedence_violated",
                    f"{rec.get('record_id')} legal hold overridden by {expected!r}",
                )
            if rec.get("tombstoned") is True and expected == "kept":
                raise StopBehaviorValidationError(
                    "tombstone_resurrection_forbidden",
                    f"{rec.get('record_id')} tombstoned record resurrected as kept",
                )
            raise StopBehaviorValidationError(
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
            raise StopBehaviorValidationError(
                "competing_writer_refused",
                f"{schema_name} must have exactly one writer, got {writers!r}",
            )
        writer_role = writers[0]
        if writer_role != expected_schema_writer.get(schema_name):
            raise StopBehaviorValidationError(
                "catalog_writer_boundary_violation",
                f"{schema_name} writer {writer_role!r} violates one-writer schema boundary",
            )
        role_grants = grants.get(writer_role, {})
        for tbl in writer_spec.get("allowed_tables", []):
            if tbl not in role_grants:
                raise StopBehaviorValidationError(
                    "missing_writer_grant",
                    f"{writer_role} missing grant on {tbl}",
                )
        for granted_tbl in role_grants:
            if not granted_tbl.startswith(f"{schema_name}."):
                raise StopBehaviorValidationError(
                    "cross_schema_writer_violation",
                    f"{writer_role} granted write outside {schema_name}: {granted_tbl}",
                )

    for ro_role in ow["read_only_roles"]:
        for tbl, ops in grants.get(ro_role, {}).items():
            write_ops = [op for op in ops if op != "SELECT"]
            if write_ops:
                raise StopBehaviorValidationError(
                    "reader_write_violation",
                    f"read-only role {ro_role} granted {write_ops!r} on {tbl}",
                )

    seen_artifacts: set[str] = set()
    for lease in ow["artifact_writer_leases"]:
        lease_id = lease.get("lease_id", "<unknown>")
        artifact = lease.get("artifact_path", "")
        if artifact in seen_artifacts:
            raise StopBehaviorValidationError(
                "overlapping_artifact_scope",
                f"duplicate lease on {artifact}",
            )
        seen_artifacts.add(artifact)
        writers = lease.get("assigned_writers", [])
        if len(writers) != 1:
            raise StopBehaviorValidationError(
                "competing_writer_refused",
                f"{lease_id} must have exactly one writer",
            )
        if lease.get("reviewer") == writers[0]:
            raise StopBehaviorValidationError(
                "self_review_forbidden",
                f"{lease_id} reviewer equals writer {writers[0]!r}",
            )


def validate_st01_bundle(
    doc_text: str,
    parent_fixture: dict[str, Any],
    st01_fixture: dict[str, Any],
    access_matrix: dict[str, Any],
) -> None:
    """Validate the complete ST01 stop-behavior verification bundle fail-closed."""
    if (
        st01_fixture.get("synthetic_only") is not True
        or st01_fixture.get("contains_real_pii_or_serials") is not False
        or st01_fixture.get("operational_approval_granted") is not False
        or st01_fixture.get("passive_discovery_only") is not True
        or st01_fixture.get("compute_execution_controls_present") is not False
    ):
        raise StopBehaviorValidationError(
            "non_synthetic_or_approval_violation",
            "ST01 fixture must remain synthetic-only, passive-only, and unapproved for prod",
        )
    if st01_fixture.get("fallback_external_access_allowed") is not False:
        raise StopBehaviorValidationError(
            "fallback_external_access_forbidden",
            "fallback_external_access_allowed must remain False",
        )

    for pin in st01_fixture.get("pinned_inputs", []):
        target = (ROOT / pin["path"]).resolve()
        if not target.is_file() or not str(target).startswith(str(ROOT)):
            raise StopBehaviorValidationError(
                "pinned_input_missing",
                f"pinned input missing: {pin['path']}",
            )
        actual = "sha256:" + hashlib.sha256(target.read_bytes()).hexdigest()
        if actual != pin["sha256"]:
            raise StopBehaviorValidationError(
                "pinned_digest_mismatch",
                f"{pin['path']}: {actual} != {pin['sha256']}",
            )

    _validate_stop_behavior_contract(doc_text, parent_fixture, st01_fixture)
    _validate_three_collections_and_passive_boundary(st01_fixture)
    _validate_bounded_cardinality_and_logging(st01_fixture)
    _validate_four_a_and_one_writer_boundaries(st01_fixture, access_matrix)


# ---------------------------------------------------------------------------
# 1. Deliverables, pinned inputs, repo hygiene, and log-schema alignment
# ---------------------------------------------------------------------------


def test_st01_deliverables_pinned_inputs_and_repo_hygiene() -> None:
    for path in (
        DOC_PATH,
        PARENT_FIXTURE_PATH,
        PARENT_VERIFIER_PATH,
        PARENT_TEST_PATH,
        ST01_FIXTURE_PATH,
        LOG_SCHEMA_PATH,
        ACCESS_MATRIX_PATH,
        OBS_SCHEMA_PATH,
        DUAL_SOURCE_PATH,
    ):
        assert path.is_file(), path

    assert not (ROOT / "db").exists()
    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()

    assert ST01_FIXTURE["work_item"] == "UAD-E19-WP18-T01-ST01"
    assert ST01_FIXTURE["issue_number"] == 1448
    assert ST01_FIXTURE["parent_work_item"] == "UAD-E19-WP18-T01"
    assert ST01_FIXTURE["parent_issue_number"] == 1427
    assert ST01_FIXTURE["epic_work_item"] == "UAD-E19-WP18"
    assert ST01_FIXTURE["epic_issue_number"] == 1405
    assert ST01_FIXTURE["deliverables"] == ["docs/agents/prompts/subtask.md"]
    assert ST01_FIXTURE["synthetic_only"] is True
    assert ST01_FIXTURE["contains_real_pii_or_serials"] is False
    assert ST01_FIXTURE["operational_approval_granted"] is False
    assert ST01_FIXTURE["passive_discovery_only"] is True
    assert ST01_FIXTURE["compute_execution_controls_present"] is False
    assert ST01_FIXTURE["fallback_external_access_allowed"] is False

    self_text = Path(__file__).read_text(encoding="utf-8")
    for label, text in (
        ("subtask.md", DOC_TEXT),
        ("e19-wp18-subtask.json", PARENT_FIXTURE_TEXT),
        ("validate_stop_behavior_examples.json", ST01_FIXTURE_TEXT),
        ("test_e19_wp18_st01", self_text),
    ):
        assert LOCAL_HOME_PATH_RE.search(text) is None, label
        for rx, secret_kind in SECRET_PATTERNS:
            assert rx.search(text) is None, (label, secret_kind)


def test_parent_t01_parity_and_log_schema_alignment() -> None:
    PARENT_TESTS.test_doc_parity_diagram_labels_and_pinned_inputs()
    PARENT_TESTS.test_all_relative_links_resolve_inside_repo_and_hygiene_holds()
    PARENT_TESTS.test_local_verification_subtask_runs_without_clarification_and_matches_golden_success()
    PARENT_TESTS.test_golden_skip_when_optional_emulator_unavailable()
    PARENT_TESTS.test_stop_behavior_insufficient_permission_matches_golden_refusal()

    policy = ST01_FIXTURE["bounded_cardinality_and_logging_policy"]
    assert policy["audit_ref_regex"] == LOG_SCHEMA["properties"]["audit_ref"]["pattern"]
    assert policy["single_line_message_regex"] == LOG_SCHEMA["properties"]["message"]["pattern"]
    assert policy["allowed_label_enums"]["component"] == LOG_SCHEMA["properties"]["component"]["enum"]
    assert (
        policy["allowed_label_enums"]["stage"]
        == LOG_SCHEMA["$defs"]["bounded_context"]["properties"]["stage"]["enum"]
    )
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


# ---------------------------------------------------------------------------
# 2. Stop behavior scenarios, golden outputs, and positive controls
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "scenario",
    ST01_FIXTURE["stop_behavior_contract"]["stop_scenarios"],
    ids=[s["scenario_id"] for s in ST01_FIXTURE["stop_behavior_contract"]["stop_scenarios"]],
)
def test_stop_behavior_scenario_matches_expected_and_golden(
    scenario: dict[str, Any],
    tmp_path: Path,
) -> None:
    actual = _run_stop_scenario(PARENT_FIXTURE, scenario, tmp_path)
    expected = scenario["expected"]

    for field, exp_val in expected.items():
        assert actual[field] == exp_val, (scenario["scenario_id"], field)

    assert actual["clarification_required"] is False
    assert actual["missing_data_replaced"] is False
    assert actual["fallback_external_access"] is False
    assert actual["parent_files_written"] == []
    assert actual["passive_discovery_only"] is True
    assert actual["compute_opt_in"] is False

    gkey = scenario.get("golden_output_key")
    if gkey is not None:
        assert actual == PARENT_FIXTURE["golden_outputs"][gkey]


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


# ---------------------------------------------------------------------------
# 3. Fail-closed negative controls (NC-01..NC-25)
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
    elif target == "pinned_input_digest":
        for pin in st01_fixture["pinned_inputs"]:
            if pin["path"] == mutation["path"]:
                pin["sha256"] = mutation["sha256"]
    elif target == "doc_replace":
        doc_text = doc_text.replace(mutation["old"], mutation["new"])
    elif target == "stop_scenario_expected":
        sid = mutation["scenario_id"]
        for sc in st01_fixture["stop_behavior_contract"]["stop_scenarios"]:
            if sc["scenario_id"] == sid:
                sc["expected"].update(mutation["patch"])
    elif target == "parent_golden_output":
        parent_fixture["golden_outputs"][mutation["golden_key"]].update(mutation["patch"])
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
    elif target == "four_a_field":
        st01_fixture["four_a_retention_tombstone_precedence"].update(mutation["patch"])
    elif target == "reconciliation_record":
        rec_id = mutation["record_id"]
        for rec in st01_fixture["four_a_retention_tombstone_precedence"]["reconciliation_records"]:
            if rec["record_id"] == rec_id:
                rec.update(mutation["patch"])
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
    with pytest.raises(StopBehaviorValidationError) as exc_info:
        validate_st01_bundle(doc_text, parent_fix, st01_fix, matrix)
    assert exc_info.value.code == control["expected_error_code"], (
        control["case_id"],
        exc_info.value.code,
        exc_info.value.detail,
    )


def test_runtime_boundary_negative_controls_fail_closed() -> None:
    sample = copy.deepcopy(ST01_FIXTURE["three_collections_and_passive_boundary"]["sample_observation"])
    assert sample == DUAL_SOURCE[0]

    # Catalog unit leaks are refused
    for catalog in ("hardware_catalog", "software_catalog"):
        res = VERIFIER.validate_collection_and_compute_boundary(catalog, sample, compute_opt_in=False)
        assert res["disposition"] == "refused"
        assert res["reason"] == "catalog_unit_leak_refused"

    # Implicit compute opt-in or workload command keys fail closed
    workload_sample = copy.deepcopy(sample)
    workload_sample["raw_value"]["run_workload"] = True
    assert VERIFIER.validate_collection_and_compute_boundary(
        "user_data", workload_sample, compute_opt_in=False
    ) == {"disposition": "refused", "reason": "compute_opt_in_required"}
    assert VERIFIER.validate_collection_and_compute_boundary(
        "user_data", sample, compute_opt_in=True
    ) == {"disposition": "refused", "reason": "compute_opt_in_required"}
