"""Offline stdlib-only ST01 contract tests for UAD-E19-WP14-T01-ST01 (#1444).

Verifies restart and disposition isolation in ``docs/agents/orchestration.md``
and ``tests/fixtures/agents/e19-wp14-orchestration.json`` against
``tests/fixtures/agents/e19-wp14-st01/verify_restart_disposition_state.json``
and the parent T01 verifier (``tests/contracts/e19_wp14_define_single_writer_review_work.py``):

  - Blocked work (``WORK-SYN-03`` at ``GATE-SCHEMA-PIN-MISSING``) remains with
    its original owner (``worker-gamma-schema``) across ``restart_hydrate``
    JSON snapshot/restore cycles without reassignment or silent status reset.
  - Unrelated safe work on disjoint scopes (``WORK-SYN-01``, ``WORK-SYN-02``)
    continues unobstructed across restarts through independent verification
    (``reviewer != writer``) and owner signoff.
  - Duplicate mutations (both refused competing writes and previously accepted
    mutations) fail closed before and after restart with
    ``duplicate_mutation_refused`` and ``silent_retry_attempted == False``.
  - Synthetic board transition log entries match expected ownership,
    disposition, reason, and zero-silent-retry invariants deterministically.
  - Bounded-cardinality labels (aligned to ``ops/observability/log-schema.json``),
    single-line scrubbed messages, and ``auditref://user_data/...`` tokens with
    ``collection_boundary == "user_data_ref_only"``.
  - Three-collection isolation (``user_data``, ``hardware_catalog``,
    ``software_catalog``), passive-only discovery, and explicit unverified fields.
  - 4A retention tombstone & legal-hold precedence on a single platform backup
    schedule (``legal_hold > tombstone > expired_ttl > kept``).
  - One-writer boundaries across PostgreSQL schemas (pinned to
    ``database/architecture/storage/access_matrix.json``) and disjoint artifact
    writer leases with independent reviewers.
  - Fail-closed negative controls (``NC-01``..``NC-22``).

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

DOC_PATH = ROOT / "docs" / "agents" / "orchestration.md"
PARENT_FIXTURE_PATH = ROOT / "tests" / "fixtures" / "agents" / "e19-wp14-orchestration.json"
PARENT_VERIFIER_PATH = ROOT / "tests" / "contracts" / "e19_wp14_define_single_writer_review_work.py"
PARENT_TEST_PATH = ROOT / "tests" / "contracts" / "test_e19_wp14_define_single_writer_review_work.py"
ST01_FIXTURE_PATH = (
    ROOT
    / "tests"
    / "fixtures"
    / "agents"
    / "e19-wp14-st01"
    / "verify_restart_disposition_state.json"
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


VERIFIER = _load_module("uad_e19_wp14_st01_parent_verifier", PARENT_VERIFIER_PATH)
PARENT_TESTS = _load_module("uad_e19_wp14_st01_parent_tests", PARENT_TEST_PATH)

DOC_TEXT = DOC_PATH.read_text(encoding="utf-8")
PARENT_FIXTURE_TEXT = PARENT_FIXTURE_PATH.read_text(encoding="utf-8")
PARENT_FIXTURE = json.loads(PARENT_FIXTURE_TEXT)
ST01_FIXTURE_TEXT = ST01_FIXTURE_PATH.read_text(encoding="utf-8")
ST01_FIXTURE = json.loads(ST01_FIXTURE_TEXT)
LOG_SCHEMA = json.loads(LOG_SCHEMA_PATH.read_text(encoding="utf-8"))
ACCESS_MATRIX = json.loads(ACCESS_MATRIX_PATH.read_text(encoding="utf-8"))
OBS_SCHEMA = json.loads(OBS_SCHEMA_PATH.read_text(encoding="utf-8"))
DUAL_SOURCE = json.loads(DUAL_SOURCE_PATH.read_text(encoding="utf-8"))


class RestartDispositionValidationError(AssertionError):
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


def _replay_with_json_restart(
    parent_fixture: dict[str, Any],
    scenario: dict[str, Any],
) -> tuple[Any, list[dict[str, Any]]]:
    """Replay a restart-disposition scenario with JSON snapshot roundtrip on restart_hydrate."""
    board = VERIFIER.OrchestrationBoard.from_fixture(parent_fixture)
    scope_errors = board.validate_disjoint_scopes()
    if scope_errors:
        raise RestartDispositionValidationError(
            "overlapping_artifact_scope",
            "; ".join(scope_errors),
        )

    results: list[dict[str, Any]] = []
    for step in scenario.get("steps", []):
        if step.get("action") == "restart_hydrate":
            persisted_json = json.dumps(board.snapshot(), sort_keys=True)
            hydrated = json.loads(persisted_json)
            board = VERIFIER.OrchestrationBoard.restore(hydrated)
        entry = board.apply_step(step)
        results.append(entry)
    return board, results


def _validate_restart_disposition_contract(
    doc_text: str,
    parent_fixture: dict[str, Any],
    st01_fixture: dict[str, Any],
) -> None:
    """Validate restart disposition, duplicate mutation refusal, and transition log."""
    if "Restart and Disposition Isolation (`ST01`)" not in doc_text:
        raise RestartDispositionValidationError(
            "missing_restart_disposition_doc_section",
            "docs/agents/orchestration.md lacks Restart and Disposition Isolation (ST01) section",
        )
    doc_errors = VERIFIER.verify_doc_parity(doc_text, parent_fixture)
    if doc_errors:
        raise RestartDispositionValidationError("doc_parity_mismatch", "; ".join(doc_errors))

    contract = st01_fixture["restart_disposition_contract"]
    blocked_work_id = contract["blocked_work_id"]
    expected_blocked_owner = contract["blocked_original_owner"]
    expected_gate_id = contract["blocked_gate_id"]

    for scenario in contract["restart_scenarios"]:
        scenario_id = scenario["scenario_id"]
        board, results = _replay_with_json_restart(parent_fixture, scenario)
        steps = scenario["steps"]
        if len(results) != len(steps) or len(board.transition_log) != len(steps):
            raise RestartDispositionValidationError(
                "transition_log_mismatch",
                f"{scenario_id}: transition log count {len(board.transition_log)} != {len(steps)}",
            )

        for idx, (step, actual, log_entry) in enumerate(zip(steps, results, board.transition_log)):
            if actual != log_entry:
                raise RestartDispositionValidationError(
                    "transition_log_mismatch",
                    f"{scenario_id} step {idx}: result != transition_log entry",
                )
            if step.get("expected_silent_retry_attempted") is not False:
                raise RestartDispositionValidationError(
                    "silent_retry_forbidden",
                    f"{scenario_id} step {idx}: silent retry expectation must be False",
                )
            if actual.get("silent_retry_attempted") is not False:
                raise RestartDispositionValidationError(
                    "silent_retry_forbidden",
                    f"{scenario_id} step {idx}: runtime silent_retry_attempted != False",
                )
            if (
                step.get("expected_reason") == "duplicate_mutation_refused"
                and step.get("expected_disposition") != "refused"
            ):
                raise RestartDispositionValidationError(
                    "duplicate_mutation_not_refused",
                    f"{scenario_id} step {idx}: duplicate mutation must have expected_disposition='refused'",
                )
            if actual["disposition"] != step["expected_disposition"]:
                if step.get("expected_reason") == "duplicate_mutation_refused":
                    raise RestartDispositionValidationError(
                        "duplicate_mutation_not_refused",
                        f"{scenario_id} step {idx}: got {actual['disposition']!r} != {step['expected_disposition']!r}",
                    )
                raise RestartDispositionValidationError(
                    "transition_log_mismatch",
                    f"{scenario_id} step {idx}: disposition {actual['disposition']!r} != {step['expected_disposition']!r}",
                )
            if actual["reason"] != step["expected_reason"]:
                raise RestartDispositionValidationError(
                    "transition_log_mismatch",
                    f"{scenario_id} step {idx}: reason {actual['reason']!r} != {step['expected_reason']!r}",
                )
            if actual["owner_after"] != step["expected_owner"]:
                raise RestartDispositionValidationError(
                    "transition_log_mismatch",
                    f"{scenario_id} step {idx}: owner_after {actual['owner_after']!r} != {step['expected_owner']!r}",
                )

        # Verify blocked work keeps original owner and blocked_gate across restarts
        final_states = scenario["expected_final_states"]
        blocked_expected = final_states[blocked_work_id]
        blocked_actual = board.records[blocked_work_id]

        if blocked_expected.get("writer") != expected_blocked_owner or blocked_actual["writer"] != expected_blocked_owner:
            raise RestartDispositionValidationError(
                "blocked_owner_reassigned",
                f"{blocked_work_id} writer {blocked_expected.get('writer')!r} != {expected_blocked_owner!r}",
            )
        if blocked_expected.get("status") != "status::blocked" or blocked_actual["status"] != "status::blocked":
            raise RestartDispositionValidationError(
                "blocked_status_lost_on_restart",
                f"{blocked_work_id} status {blocked_expected.get('status')!r} != 'status::blocked'",
            )
        if (
            blocked_expected.get("blocked_gate_id") != expected_gate_id
            or blocked_actual["blocked_gate"]["gate_id"] != expected_gate_id
            or blocked_actual["blocked_gate"].get("owner_unchanged") is not True
        ):
            raise RestartDispositionValidationError(
                "blocked_gate_lost_on_restart",
                f"{blocked_work_id} lost blocked_gate {expected_gate_id}",
            )

        # Verify unrelated safe work continued without being stalled by blocked work
        for safe_id in contract["unrelated_safe_work_ids"]:
            safe_expected = final_states[safe_id]
            safe_actual = board.records[safe_id]
            if safe_expected.get("status") == "status::blocked" or safe_actual["status"] == "status::blocked":
                raise RestartDispositionValidationError(
                    "unrelated_safe_work_stalled",
                    f"{safe_id} must not be stalled when {blocked_work_id} is blocked",
                )
            for key in ("status", "phase", "writer", "blocked_gate"):
                if safe_actual.get(key) != safe_expected.get(key):
                    raise RestartDispositionValidationError(
                        "unrelated_safe_work_stalled",
                        f"{safe_id}.{key} expected {safe_expected.get(key)!r}, got {safe_actual.get(key)!r}",
                    )


def _validate_three_collections_and_passive_boundary(st01_fixture: dict[str, Any]) -> None:
    """Validate user_data vs catalog boundaries and passive-only constraints."""
    tc = st01_fixture["three_collections_and_passive_boundary"]
    if tuple(tc.get("required_collections", ())) != REQUIRED_COLLECTIONS:
        raise RestartDispositionValidationError(
            "three_collections_mismatch",
            f"unexpected collections {tc.get('required_collections')!r}",
        )
    if tc.get("passive_discovery_only") is not True or tc.get("compute_opt_in_default") is not False:
        raise RestartDispositionValidationError(
            "compute_opt_in_required",
            "passive_discovery_only must be True and compute_opt_in_default must be False",
        )

    sample = tc["sample_observation"]
    if not (set(OBS_SCHEMA["required"]) <= set(sample.keys())):
        raise RestartDispositionValidationError(
            "observation_schema_mismatch",
            "sample_observation missing required v1 schema fields",
        )
    if sample.get("catalog_id") is not None or sample.get("match_confidence") is not None:
        raise RestartDispositionValidationError(
            "unverified_field_fabricated",
            "unmatched sample_observation must keep catalog_id and match_confidence null",
        )

    ok = VERIFIER.validate_collection_and_compute_boundary("user_data", sample, compute_opt_in=False)
    if ok != {"disposition": "accepted", "reason": "ok", "target_collection": "user_data"}:
        raise RestartDispositionValidationError(
            "three_collections_mismatch",
            f"user_data passive boundary check failed: {ok!r}",
        )

    for catalog in ("hardware_catalog", "software_catalog"):
        leak = VERIFIER.validate_collection_and_compute_boundary(catalog, sample, compute_opt_in=False)
        if leak.get("disposition") != "refused" or leak.get("reason") != "catalog_unit_leak_refused":
            raise RestartDispositionValidationError(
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
                raise RestartDispositionValidationError(
                    "unbounded_label_cardinality",
                    f"{evt_id} uses forbidden/unbounded label key {key!r}",
                )
            if key in allowed_enums and val not in allowed_enums[key]:
                raise RestartDispositionValidationError(
                    "undeclared_label_value",
                    f"{evt_id} label {key}={val!r} outside bounded enum",
                )
        if set(labels.keys()) != allowed_label_keys:
            raise RestartDispositionValidationError(
                "unbounded_label_cardinality",
                f"{evt_id} label key set mismatch",
            )

        msg = evt.get("message", "")
        if not line_re.fullmatch(msg):
            raise RestartDispositionValidationError(
                "multiline_or_unscrubbed_message",
                f"{evt_id} message violates single-line scrubbed regex",
            )
        if UUID_RE.search(msg) or LOCAL_HOME_PATH_RE.search(msg):
            raise RestartDispositionValidationError(
                "multiline_or_unscrubbed_message",
                f"{evt_id} message leaks raw UUID or local path",
            )
        for marker in forbidden_markers:
            if marker in msg:
                raise RestartDispositionValidationError(
                    "multiline_or_unscrubbed_message",
                    f"{evt_id} message leaks forbidden marker {marker!r}",
                )
        for rx, secret_label in SECRET_PATTERNS:
            if rx.search(msg):
                raise RestartDispositionValidationError(
                    "multiline_or_unscrubbed_message",
                    f"{evt_id} message leaks secret pattern {secret_label}",
                )

        audit_ref = evt.get("audit_ref")
        boundary = evt.get("collection_boundary")
        if not isinstance(audit_ref, str) or ".." in audit_ref or not audit_ref_re.fullmatch(audit_ref):
            raise RestartDispositionValidationError(
                "invalid_audit_ref",
                f"{evt_id} invalid audit_ref {audit_ref!r}",
            )
        if boundary != "user_data_ref_only":
            raise RestartDispositionValidationError(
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
        raise RestartDispositionValidationError(
            "per_tenant_backup_schedule_forbidden",
            "4A requires single_platform_schedule",
        )
    if four_a.get("per_tenant_backup_schedules_allowed") is not False:
        raise RestartDispositionValidationError(
            "per_tenant_backup_schedule_forbidden",
            "per_tenant_backup_schedules_allowed must be False",
        )
    if four_a.get("tombstone_storage_schema") != "user_data":
        raise RestartDispositionValidationError(
            "tombstone_schema_violation",
            "tombstones must remain in user_data",
        )
    if tuple(four_a.get("covered_schemas", ())) != REQUIRED_COLLECTIONS:
        raise RestartDispositionValidationError(
            "three_collections_mismatch",
            "4A backup coverage must match three collections",
        )

    for rec in four_a.get("reconciliation_records", []):
        computed = _reconcile_4a_record(rec)
        expected = rec.get("expected_disposition")
        if computed != expected:
            if rec.get("active_legal_hold") is True and expected != "held":
                raise RestartDispositionValidationError(
                    "legal_hold_precedence_violated",
                    f"{rec.get('record_id')} legal hold overridden by {expected!r}",
                )
            if rec.get("tombstoned") is True and expected == "kept":
                raise RestartDispositionValidationError(
                    "tombstone_resurrection_forbidden",
                    f"{rec.get('record_id')} tombstoned record resurrected as kept",
                )
            raise RestartDispositionValidationError(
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
            raise RestartDispositionValidationError(
                "competing_writer_refused",
                f"{schema_name} must have exactly one writer, got {writers!r}",
            )
        writer_role = writers[0]
        if writer_role != expected_schema_writer.get(schema_name):
            raise RestartDispositionValidationError(
                "catalog_writer_boundary_violation",
                f"{schema_name} writer {writer_role!r} violates one-writer schema boundary",
            )
        role_grants = grants.get(writer_role, {})
        for tbl in writer_spec.get("allowed_tables", []):
            if tbl not in role_grants:
                raise RestartDispositionValidationError(
                    "missing_writer_grant",
                    f"{writer_role} missing grant on {tbl}",
                )
        for granted_tbl in role_grants:
            if not granted_tbl.startswith(f"{schema_name}."):
                raise RestartDispositionValidationError(
                    "cross_schema_writer_violation",
                    f"{writer_role} granted write outside {schema_name}: {granted_tbl}",
                )

    for ro_role in ow["read_only_roles"]:
        for tbl, ops in grants.get(ro_role, {}).items():
            write_ops = [op for op in ops if op != "SELECT"]
            if write_ops:
                raise RestartDispositionValidationError(
                    "reader_write_violation",
                    f"read-only role {ro_role} granted {write_ops!r} on {tbl}",
                )

    seen_artifacts: set[str] = set()
    for lease in ow["artifact_writer_leases"]:
        lease_id = lease.get("lease_id", "<unknown>")
        artifact = lease.get("artifact_path", "")
        if artifact in seen_artifacts:
            raise RestartDispositionValidationError(
                "overlapping_artifact_scope",
                f"duplicate lease on {artifact}",
            )
        seen_artifacts.add(artifact)
        writers = lease.get("assigned_writers", [])
        if len(writers) != 1:
            raise RestartDispositionValidationError(
                "competing_writer_refused",
                f"{lease_id} must have exactly one writer",
            )
        if lease.get("reviewer") == writers[0]:
            raise RestartDispositionValidationError(
                "self_review_forbidden",
                f"{lease_id} reviewer equals writer {writers[0]!r}",
            )


def validate_st01_bundle(
    doc_text: str,
    parent_fixture: dict[str, Any],
    st01_fixture: dict[str, Any],
    access_matrix: dict[str, Any],
) -> None:
    """Validate the complete ST01 restart and disposition verification bundle fail-closed."""
    if (
        st01_fixture.get("synthetic_only") is not True
        or st01_fixture.get("contains_real_pii_or_serials") is not False
        or st01_fixture.get("operational_approval_granted") is not False
        or st01_fixture.get("passive_discovery_only") is not True
        or st01_fixture.get("compute_execution_controls_present") is not False
    ):
        raise RestartDispositionValidationError(
            "non_synthetic_or_approval_violation",
            "ST01 fixture must remain synthetic-only, passive-only, and unapproved for prod",
        )

    for pin in st01_fixture.get("pinned_inputs", []):
        target = (ROOT / pin["path"]).resolve()
        if not target.is_file() or not str(target).startswith(str(ROOT)):
            raise RestartDispositionValidationError(
                "pinned_input_missing",
                f"pinned input missing: {pin['path']}",
            )
        actual = "sha256:" + hashlib.sha256(target.read_bytes()).hexdigest()
        if actual != pin["sha256"]:
            raise RestartDispositionValidationError(
                "pinned_digest_mismatch",
                f"{pin['path']}: {actual} != {pin['sha256']}",
            )

    _validate_restart_disposition_contract(doc_text, parent_fixture, st01_fixture)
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

    assert ST01_FIXTURE["work_item"] == "UAD-E19-WP14-T01-ST01"
    assert ST01_FIXTURE["issue_number"] == 1444
    assert ST01_FIXTURE["parent_work_item"] == "UAD-E19-WP14-T01"
    assert ST01_FIXTURE["parent_issue_number"] == 1423
    assert ST01_FIXTURE["epic_work_item"] == "UAD-E19-WP14"
    assert ST01_FIXTURE["epic_issue_number"] == 1401
    assert ST01_FIXTURE["deliverables"] == ["docs/agents/orchestration.md"]
    assert ST01_FIXTURE["synthetic_only"] is True
    assert ST01_FIXTURE["contains_real_pii_or_serials"] is False
    assert ST01_FIXTURE["operational_approval_granted"] is False
    assert ST01_FIXTURE["passive_discovery_only"] is True
    assert ST01_FIXTURE["compute_execution_controls_present"] is False

    self_text = Path(__file__).read_text(encoding="utf-8")
    for label, text in (
        ("orchestration.md", DOC_TEXT),
        ("e19-wp14-orchestration.json", PARENT_FIXTURE_TEXT),
        ("verify_restart_disposition_state.json", ST01_FIXTURE_TEXT),
        ("test_e19_wp14_st01", self_text),
    ):
        assert LOCAL_HOME_PATH_RE.search(text) is None, label
        for rx, secret_kind in SECRET_PATTERNS:
            assert rx.search(text) is None, (label, secret_kind)


def test_parent_t01_parity_and_log_schema_alignment() -> None:
    PARENT_TESTS.test_doc_parity_diagram_labels_and_pinned_inputs()
    PARENT_TESTS.test_all_relative_links_resolve_inside_repo_and_hygiene_holds()
    PARENT_TESTS.test_tt05_restart_disposition_duplicate_mutation_refusal_and_transition_log()

    policy = ST01_FIXTURE["bounded_cardinality_and_logging_policy"]
    assert policy["audit_ref_regex"] == LOG_SCHEMA["properties"]["audit_ref"]["pattern"]
    assert policy["single_line_message_regex"] == LOG_SCHEMA["properties"]["message"]["pattern"]
    assert policy["allowed_label_enums"]["component"] == LOG_SCHEMA["properties"]["component"]["enum"]
    assert policy["allowed_label_enums"]["stage"] == LOG_SCHEMA["$defs"]["bounded_context"]["properties"]["stage"]["enum"]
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
# 2. Restart hydration, duplicate mutation refusal, and transition log checks
# ---------------------------------------------------------------------------


def test_restart_json_roundtrip_preserves_blocked_owner_and_closed_mutations() -> None:
    scenario = ST01_FIXTURE["restart_disposition_contract"]["restart_scenarios"][0]
    board, results = _replay_with_json_restart(PARENT_FIXTURE, scenario)

    assert len(results) == len(scenario["steps"])
    assert len(board.transition_log) == len(scenario["steps"])

    # Blocked item stays with worker-gamma-schema across both JSON restarts
    blocked_rec = board.records["WORK-SYN-03"]
    assert blocked_rec["status"] == "status::blocked"
    assert blocked_rec["writer"] == "worker-gamma-schema"
    assert blocked_rec["blocked_gate"]["gate_id"] == "GATE-SCHEMA-PIN-MISSING"
    assert blocked_rec["blocked_gate"]["owner_unchanged"] is True

    # Unrelated safe work continued across restarts
    assert board.records["WORK-SYN-01"]["status"] == "status::done"
    assert board.records["WORK-SYN-01"]["phase"] == "phase::delivered"
    assert board.records["WORK-SYN-01"]["writer"] == "worker-alpha-docs"
    assert board.records["WORK-SYN-02"]["status"] == "status::in_progress"
    assert board.records["WORK-SYN-02"]["phase"] == "phase::review"
    assert board.records["WORK-SYN-02"]["writer"] == "worker-beta-fixtures"

    # Both immediate and post-restart duplicate mutations failed closed with zero silent retries
    dup_entries = [e for e in board.transition_log if e["reason"] == "duplicate_mutation_refused"]
    assert len(dup_entries) == 3
    for entry in dup_entries:
        assert entry["disposition"] == "refused"
        assert entry["silent_retry_attempted"] is False

    # If a restart drops seen_mutations, replaying a refused mutation would lose idempotency
    corrupted_snapshot = board.snapshot()
    corrupted_snapshot["seen_mutations"] = []
    corrupted_board = VERIFIER.OrchestrationBoard.restore(corrupted_snapshot)
    replayed_without_seen = corrupted_board.apply_step(
        {
            "mutation_id": "mut-rs01-08-alpha-signoff",
            "work_id": "WORK-SYN-01",
            "actor": "owner-release-01",
            "action": "owner_signoff",
        }
    )
    assert replayed_without_seen["reason"] != "duplicate_mutation_refused"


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
# 3. Fail-closed negative controls (NC-01..NC-22)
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
    elif target == "restart_final_state":
        for sc in st01_fixture["restart_disposition_contract"]["restart_scenarios"]:
            if sc["scenario_id"] == mutation["scenario_id"]:
                sc["expected_final_states"][mutation["work_id"]].update(mutation["patch"])
    elif target == "restart_step":
        for sc in st01_fixture["restart_disposition_contract"]["restart_scenarios"]:
            if sc["scenario_id"] == mutation["scenario_id"]:
                sc["steps"][mutation["step_index"]].update(mutation["patch"])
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
    with pytest.raises(RestartDispositionValidationError) as exc_info:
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
