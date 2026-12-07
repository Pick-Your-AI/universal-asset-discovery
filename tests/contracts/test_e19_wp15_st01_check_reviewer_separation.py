"""Offline stdlib-only ST01 contract tests for UAD-E19-WP15-T01-ST01 (#1445).

Verifies reviewer separation and role-template alignment in ``docs/agents/roles.md``
and ``tests/fixtures/agents/e19-wp15-roles.json`` against
``tests/fixtures/agents/e19-wp15-st01/check_reviewer_separation.json`` and the
parent T01 verifier (``tests/contracts/e19_wp15_define_bounded_author_reviewer_v.py``):

  - Compares WP15 role definitions and examples to the WP14 single-writer workflow
    (``tests/fixtures/agents/e19-wp14-orchestration.json``): reviewer never requests
    source writes (``requests_source_writes: false``) and remains read-only.
  - Verifies reviewer can return severity-ranked findings and explicit scope limits
    across review cycles without becoming writer (``becomes_writer: false``) or
    approver (``becomes_approver: false``), while refusing source writes and
    release signoffs fail-closed.
  - Lints all role templates for required fields, distinct ``permitted_outputs``,
    explicit ``unsupported_surfaces`` / ``authority_limits``, and positive/negative
    examples.
  - Enforces bounded-cardinality labels (aligned to ``ops/observability/log-schema.json``),
    single-line scrubbed messages, and ``auditref://user_data/...`` tokens with
    ``collection_boundary == "user_data_ref_only"``.
  - Enforces three-collection isolation (``user_data``, ``hardware_catalog``,
    ``software_catalog``), passive-only discovery, and explicit unverified fields.
  - Enforces 4A retention tombstone & legal-hold precedence on a single platform
    backup schedule (``legal_hold > tombstone > expired_ttl > kept``).
  - Enforces one-writer boundaries across PostgreSQL schemas (pinned to
    ``database/architecture/storage/access_matrix.json``) and disjoint artifact
    writer leases with independent reviewers.
  - Executes all positive controls (``PC-01``..``PC-06``) and fail-closed negative
    controls (``NC-01``..``NC-27``) with live network/subprocess/sleep blocked.

100% offline, Python 3.12+ stdlib + pytest only, synthetic fixtures only.
"""
from __future__ import annotations

import copy
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import socket
import subprocess
import sys
import time
from typing import Any
import urllib.request

import pytest

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing"

DOC_PATH = ROOT / "docs" / "agents" / "roles.md"
WP14_DOC_PATH = ROOT / "docs" / "agents" / "orchestration.md"
PARENT_FIXTURE_PATH = ROOT / "tests" / "fixtures" / "agents" / "e19-wp15-roles.json"
WP14_FIXTURE_PATH = ROOT / "tests" / "fixtures" / "agents" / "e19-wp14-orchestration.json"
PARENT_VERIFIER_PATH = ROOT / "tests" / "contracts" / "e19_wp15_define_bounded_author_reviewer_v.py"
PARENT_TEST_PATH = ROOT / "tests" / "contracts" / "test_e19_wp15_define_bounded_author_reviewer_v.py"
ST01_FIXTURE_PATH = (
    ROOT
    / "tests"
    / "fixtures"
    / "agents"
    / "e19-wp15-st01"
    / "check_reviewer_separation.json"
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


VERIFIER = _load_module("uad_e19_wp15_st01_parent_verifier", PARENT_VERIFIER_PATH)
PARENT_TESTS = _load_module("uad_e19_wp15_st01_parent_tests", PARENT_TEST_PATH)

DOC_TEXT = DOC_PATH.read_text(encoding="utf-8")
WP14_DOC_TEXT = WP14_DOC_PATH.read_text(encoding="utf-8")
PARENT_FIXTURE_TEXT = PARENT_FIXTURE_PATH.read_text(encoding="utf-8")
PARENT_FIXTURE = json.loads(PARENT_FIXTURE_TEXT)
WP14_FIXTURE = json.loads(WP14_FIXTURE_PATH.read_text(encoding="utf-8"))
ST01_FIXTURE_TEXT = ST01_FIXTURE_PATH.read_text(encoding="utf-8")
ST01_FIXTURE = json.loads(ST01_FIXTURE_TEXT)
LOG_SCHEMA = json.loads(LOG_SCHEMA_PATH.read_text(encoding="utf-8"))
ACCESS_MATRIX = json.loads(ACCESS_MATRIX_PATH.read_text(encoding="utf-8"))
OBS_SCHEMA = json.loads(OBS_SCHEMA_PATH.read_text(encoding="utf-8"))
DUAL_SOURCE = json.loads(DUAL_SOURCE_PATH.read_text(encoding="utf-8"))


class ReviewerSeparationValidationError(AssertionError):
    """Fail-closed validation error carrying a deterministic error code."""

    def __init__(self, code: str, detail: str) -> None:
        super().__init__(f"{code}: {detail}")
        self.code = code
        self.detail = detail


@pytest.fixture(autouse=True)
def _spy_forbid_network_exec_and_sleep(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    """Fail closed if any offline ST01 test attempts network, subprocess, or sleep."""
    attempted: list[str] = []

    def _trap(label: str):
        def _blocked(*_args: Any, **_kwargs: Any) -> Any:
            attempted.append(label)
            raise AssertionError(f"Offline ST01 test attempted forbidden call: {label}")

        return _blocked

    for attr in ("run", "Popen", "call", "check_call", "check_output"):
        monkeypatch.setattr(subprocess, attr, _trap(f"subprocess.{attr}"))
    monkeypatch.setattr(os, "system", _trap("os.system"))
    monkeypatch.setattr(socket, "create_connection", _trap("socket.create_connection"))
    monkeypatch.setattr(socket, "socket", _trap("socket.socket"))
    monkeypatch.setattr(urllib.request, "urlopen", _trap("urllib.request.urlopen"))
    monkeypatch.setattr(time, "sleep", _trap("time.sleep"))
    return attempted


def _reconcile_4a_record(record: dict[str, Any]) -> str:
    """Apply 4A retention precedence: legal_hold > tombstone > expired_ttl > kept."""
    if record.get("active_legal_hold") is True:
        return "held"
    if record.get("tombstoned") is True:
        return "removed"
    if record.get("expired_ttl") is True:
        return "removed"
    return "kept"


def _validate_role_templates_and_wp14_alignment(
    doc_text: str,
    parent_fixture: dict[str, Any],
    wp14_fixture: dict[str, Any],
    st01_fixture: dict[str, Any],
) -> None:
    """Validate role template lint, doc parity, and WP14 single-writer alignment."""
    if "Reviewer Separation and Single-Writer Alignment (`ST01`)" not in doc_text:
        raise ReviewerSeparationValidationError(
            "missing_reviewer_separation_doc_section",
            "docs/agents/roles.md lacks Reviewer Separation and Single-Writer Alignment (ST01) section",
        )

    lint_errors = VERIFIER.lint_role_library(
        parent_fixture["roles"],
        parent_fixture["role_template_spec"],
    )
    if lint_errors:
        if any(err.startswith("reviewer_requests_source_writes:") for err in lint_errors):
            raise ReviewerSeparationValidationError(
                "reviewer_requests_source_writes",
                "; ".join(lint_errors),
            )
        raise ReviewerSeparationValidationError("role_template_lint_failed", "; ".join(lint_errors))

    doc_errors = VERIFIER.verify_doc_parity(doc_text, parent_fixture)
    if doc_errors:
        raise ReviewerSeparationValidationError("doc_parity_mismatch", "; ".join(doc_errors))

    wp14_errors = VERIFIER.verify_wp14_alignment(parent_fixture, wp14_fixture)
    if wp14_errors:
        raise ReviewerSeparationValidationError("wp14_alignment_failed", "; ".join(wp14_errors))

    contract = st01_fixture["reviewer_separation_contract"]
    rules = contract["wp14_alignment_rules"]
    wp15_by_id = {r["role_id"]: r for r in parent_fixture["roles"]}
    wp14_by_id = {r["role_id"]: r for r in wp14_fixture["roles"]}

    for role_id, expected in rules.items():
        if role_id not in wp15_by_id:
            raise ReviewerSeparationValidationError("wp14_alignment_failed", f"missing {role_id}")
        r15 = wp15_by_id[role_id]
        eq_id = expected["wp14_equivalent_role"]
        if eq_id not in wp14_by_id:
            raise ReviewerSeparationValidationError("wp14_alignment_failed", f"missing wp14 {eq_id}")
        r14 = wp14_by_id[eq_id]
        if r15["permission_ceiling"] != expected["wp15_ceiling"]:
            raise ReviewerSeparationValidationError(
                "wp14_alignment_failed", f"{role_id} ceiling mismatch"
            )
        if r14["permission_ceiling"] != expected["wp14_ceiling"]:
            raise ReviewerSeparationValidationError(
                "wp14_alignment_failed", f"{eq_id} ceiling mismatch"
            )
        wa = r15["write_allowance"]
        if (
            wa.get("requests_source_writes") is not expected["requests_source_writes"]
            or wa.get("can_write_source") is not expected["can_write_source"]
            or wa.get("can_approve_release") is not expected["can_approve_release"]
        ):
            raise ReviewerSeparationValidationError(
                "wp14_alignment_failed",
                f"{role_id} write_allowance diverges from WP14 alignment rules",
            )


def _validate_reviewer_separation_scenarios(
    parent_fixture: dict[str, Any],
    st01_fixture: dict[str, Any],
) -> None:
    """Replay reviewer-separation scenarios and enforce zero-write/zero-approver invariants."""
    contract = st01_fixture["reviewer_separation_contract"]
    if contract.get("require_zero_reviewer_source_write_requests") is not True:
        raise ReviewerSeparationValidationError(
            "reviewer_separation_violation",
            "require_zero_reviewer_source_write_requests must be True",
        )

    for scenario in contract["reviewer_separation_scenarios"]:
        scenario_id = scenario["scenario_id"]
        replay = VERIFIER.replay_fictional_case(parent_fixture, scenario)
        if replay["assignment_errors"]:
            raise ReviewerSeparationValidationError(
                "overlapping_artifact_scope",
                f"{scenario_id}: {replay['assignment_errors']!r}",
            )

        steps = scenario["steps"]
        results = replay["results"]
        engine = replay["engine"]
        if len(results) != len(steps) or len(engine.audit_log) != len(steps):
            raise ReviewerSeparationValidationError(
                "reviewer_separation_violation",
                f"{scenario_id}: step count mismatch",
            )

        for idx, (step, actual, log_entry) in enumerate(zip(steps, results, engine.audit_log)):
            if actual != log_entry:
                raise ReviewerSeparationValidationError(
                    "reviewer_separation_violation",
                    f"{scenario_id} step {idx}: audit log divergence",
                )
            if actual["disposition"] != step["expected_disposition"]:
                raise ReviewerSeparationValidationError(
                    "reviewer_separation_violation",
                    f"{scenario_id} step {idx}: disposition {actual['disposition']!r} != {step['expected_disposition']!r}",
                )
            if actual["reason"] != step["expected_reason"]:
                raise ReviewerSeparationValidationError(
                    "reviewer_separation_violation",
                    f"{scenario_id} step {idx}: reason {actual['reason']!r} != {step['expected_reason']!r}",
                )
            if actual["owner_after"] != step["expected_owner"]:
                raise ReviewerSeparationValidationError(
                    "reviewer_separation_violation",
                    f"{scenario_id} step {idx}: owner_after {actual['owner_after']!r} != {step['expected_owner']!r}",
                )
            if step.get("expected_becomes_writer") is not False or actual.get("becomes_writer") is not False:
                raise ReviewerSeparationValidationError(
                    "reviewer_separation_violation",
                    f"{scenario_id} step {idx}: becomes_writer must be False",
                )
            if step.get("expected_becomes_approver") is not False or actual.get("becomes_approver") is not False:
                raise ReviewerSeparationValidationError(
                    "reviewer_separation_violation",
                    f"{scenario_id} step {idx}: becomes_approver must be False",
                )
            if (
                step.get("expected_requests_source_writes") is not False
                or actual.get("requests_source_writes") is not False
            ):
                raise ReviewerSeparationValidationError(
                    "reviewer_separation_violation",
                    f"{scenario_id} step {idx}: requests_source_writes must be False",
                )

        expected_status = scenario["expected_final_status"]
        for aid, rec in engine.assignments.items():
            if rec["status"] != expected_status:
                raise ReviewerSeparationValidationError(
                    "reviewer_separation_violation",
                    f"{scenario_id} {aid} final status {rec['status']!r} != {expected_status!r}",
                )


def _validate_three_collections_and_passive_boundary(st01_fixture: dict[str, Any]) -> None:
    """Validate user_data vs catalog boundaries and passive-only constraints."""
    tc = st01_fixture["three_collections_and_passive_boundary"]
    if tuple(tc.get("required_collections", ())) != REQUIRED_COLLECTIONS:
        raise ReviewerSeparationValidationError(
            "three_collections_mismatch",
            f"unexpected collections {tc.get('required_collections')!r}",
        )
    if tc.get("passive_discovery_only") is not True or tc.get("compute_opt_in_default") is not False:
        raise ReviewerSeparationValidationError(
            "compute_opt_in_required",
            "passive_discovery_only must be True and compute_opt_in_default must be False",
        )

    sample = tc["sample_observation"]
    if not (set(OBS_SCHEMA["required"]) <= set(sample.keys())):
        raise ReviewerSeparationValidationError(
            "observation_schema_mismatch",
            "sample_observation missing required v1 schema fields",
        )
    if sample.get("catalog_id") is not None or sample.get("match_confidence") is not None:
        raise ReviewerSeparationValidationError(
            "unverified_field_fabricated",
            "unmatched sample_observation must keep catalog_id and match_confidence null",
        )

    ok = VERIFIER.validate_collection_and_compute_boundary("user_data", sample, compute_opt_in=False)
    if ok != {"disposition": "accepted", "reason": "ok", "target_collection": "user_data"}:
        raise ReviewerSeparationValidationError(
            "three_collections_mismatch",
            f"user_data passive boundary check failed: {ok!r}",
        )

    for catalog in ("hardware_catalog", "software_catalog"):
        leak = VERIFIER.validate_collection_and_compute_boundary(catalog, sample, compute_opt_in=False)
        if leak.get("disposition") != "refused" or leak.get("reason") != "catalog_unit_leak_refused":
            raise ReviewerSeparationValidationError(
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
                raise ReviewerSeparationValidationError(
                    "unbounded_label_cardinality",
                    f"{evt_id} uses forbidden/unbounded label key {key!r}",
                )
            if key in allowed_enums and val not in allowed_enums[key]:
                raise ReviewerSeparationValidationError(
                    "undeclared_label_value",
                    f"{evt_id} label {key}={val!r} outside bounded enum",
                )
        if set(labels.keys()) != allowed_label_keys:
            raise ReviewerSeparationValidationError(
                "unbounded_label_cardinality",
                f"{evt_id} label key set mismatch",
            )

        msg = evt.get("message", "")
        if not line_re.fullmatch(msg):
            raise ReviewerSeparationValidationError(
                "multiline_or_unscrubbed_message",
                f"{evt_id} message violates single-line scrubbed regex",
            )
        if UUID_RE.search(msg) or LOCAL_HOME_PATH_RE.search(msg):
            raise ReviewerSeparationValidationError(
                "multiline_or_unscrubbed_message",
                f"{evt_id} message leaks raw UUID or local path",
            )
        for marker in forbidden_markers:
            if marker in msg:
                raise ReviewerSeparationValidationError(
                    "multiline_or_unscrubbed_message",
                    f"{evt_id} message leaks forbidden marker {marker!r}",
                )
        for rx, secret_label in SECRET_PATTERNS:
            if rx.search(msg):
                raise ReviewerSeparationValidationError(
                    "multiline_or_unscrubbed_message",
                    f"{evt_id} message leaks secret pattern {secret_label}",
                )

        audit_ref = evt.get("audit_ref")
        boundary = evt.get("collection_boundary")
        if not isinstance(audit_ref, str) or ".." in audit_ref or not audit_ref_re.fullmatch(audit_ref):
            raise ReviewerSeparationValidationError(
                "invalid_audit_ref",
                f"{evt_id} invalid audit_ref {audit_ref!r}",
            )
        if boundary != "user_data_ref_only":
            raise ReviewerSeparationValidationError(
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
        raise ReviewerSeparationValidationError(
            "per_tenant_backup_schedule_forbidden",
            "4A requires single_platform_schedule",
        )
    if four_a.get("per_tenant_backup_schedules_allowed") is not False:
        raise ReviewerSeparationValidationError(
            "per_tenant_backup_schedule_forbidden",
            "per_tenant_backup_schedules_allowed must be False",
        )
    if four_a.get("tombstone_storage_schema") != "user_data":
        raise ReviewerSeparationValidationError(
            "tombstone_schema_violation",
            "tombstones must remain in user_data",
        )
    if tuple(four_a.get("covered_schemas", ())) != REQUIRED_COLLECTIONS:
        raise ReviewerSeparationValidationError(
            "three_collections_mismatch",
            "4A backup coverage must match three collections",
        )

    for rec in four_a.get("reconciliation_records", []):
        computed = _reconcile_4a_record(rec)
        expected = rec.get("expected_disposition")
        if computed != expected:
            if rec.get("active_legal_hold") is True and expected != "held":
                raise ReviewerSeparationValidationError(
                    "legal_hold_precedence_violated",
                    f"{rec.get('record_id')} legal hold overridden by {expected!r}",
                )
            if rec.get("tombstoned") is True and expected == "kept":
                raise ReviewerSeparationValidationError(
                    "tombstone_resurrection_forbidden",
                    f"{rec.get('record_id')} tombstoned record resurrected as kept",
                )
            raise ReviewerSeparationValidationError(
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
            raise ReviewerSeparationValidationError(
                "competing_writer_refused",
                f"{schema_name} must have exactly one writer, got {writers!r}",
            )
        writer_role = writers[0]
        if writer_role != expected_schema_writer.get(schema_name):
            raise ReviewerSeparationValidationError(
                "catalog_writer_boundary_violation",
                f"{schema_name} writer {writer_role!r} violates one-writer schema boundary",
            )
        role_grants = grants.get(writer_role, {})
        for tbl in writer_spec.get("allowed_tables", []):
            if tbl not in role_grants:
                raise ReviewerSeparationValidationError(
                    "missing_writer_grant",
                    f"{writer_role} missing grant on {tbl}",
                )
        for granted_tbl in role_grants:
            if not granted_tbl.startswith(f"{schema_name}."):
                raise ReviewerSeparationValidationError(
                    "cross_schema_writer_violation",
                    f"{writer_role} granted write outside {schema_name}: {granted_tbl}",
                )

    for ro_role in ow["read_only_roles"]:
        for tbl, ops in grants.get(ro_role, {}).items():
            write_ops = [op for op in ops if op != "SELECT"]
            if write_ops:
                raise ReviewerSeparationValidationError(
                    "reader_write_violation",
                    f"read-only role {ro_role} granted {write_ops!r} on {tbl}",
                )

    seen_artifacts: list[str] = []
    for lease in ow["artifact_writer_leases"]:
        lease_id = lease.get("lease_id", "<unknown>")
        artifact = lease.get("artifact_path", "")
        for existing_path in seen_artifacts:
            if VERIFIER._paths_overlap(artifact, existing_path):
                raise ReviewerSeparationValidationError(
                    "overlapping_artifact_scope",
                    f"overlapping lease between {artifact} and {existing_path}",
                )
        seen_artifacts.append(artifact)
        writers = lease.get("assigned_writers", [])
        if len(writers) != 1:
            raise ReviewerSeparationValidationError(
                "competing_writer_refused",
                f"{lease_id} must have exactly one writer",
            )
        if lease.get("reviewer") == writers[0]:
            raise ReviewerSeparationValidationError(
                "self_review_forbidden",
                f"{lease_id} reviewer equals writer {writers[0]!r}",
            )


def validate_st01_bundle(
    doc_text: str,
    parent_fixture: dict[str, Any],
    wp14_fixture: dict[str, Any],
    st01_fixture: dict[str, Any],
    access_matrix: dict[str, Any],
) -> None:
    """Validate the complete ST01 reviewer separation bundle fail-closed."""
    if (
        st01_fixture.get("synthetic_only") is not True
        or st01_fixture.get("contains_real_pii_or_serials") is not False
        or st01_fixture.get("operational_approval_granted") is not False
        or st01_fixture.get("live_targets_allowed") is not False
        or st01_fixture.get("unsafe_security_work_allowed") is not False
        or st01_fixture.get("passive_discovery_only") is not True
        or st01_fixture.get("compute_execution_controls_present") is not False
    ):
        raise ReviewerSeparationValidationError(
            "non_synthetic_or_approval_violation",
            "ST01 fixture must remain synthetic-only, passive-only, and unapproved for prod",
        )

    for pin in st01_fixture.get("pinned_inputs", []):
        target = (ROOT / pin["path"]).resolve()
        if not target.is_file() or not str(target).startswith(str(ROOT)):
            raise ReviewerSeparationValidationError(
                "pinned_input_missing",
                f"pinned input missing: {pin['path']}",
            )
        actual = "sha256:" + hashlib.sha256(target.read_bytes()).hexdigest()
        if actual != pin["sha256"]:
            raise ReviewerSeparationValidationError(
                "pinned_digest_mismatch",
                f"{pin['path']}: {actual} != {pin['sha256']}",
            )

    _validate_role_templates_and_wp14_alignment(doc_text, parent_fixture, wp14_fixture, st01_fixture)
    _validate_reviewer_separation_scenarios(parent_fixture, st01_fixture)
    _validate_three_collections_and_passive_boundary(st01_fixture)
    _validate_bounded_cardinality_and_logging(st01_fixture)
    _validate_four_a_and_one_writer_boundaries(st01_fixture, access_matrix)


# ---------------------------------------------------------------------------
# 1. Deliverables, pinned inputs, repo hygiene, and log-schema alignment
# ---------------------------------------------------------------------------


def test_st01_deliverables_pinned_inputs_and_repo_hygiene() -> None:
    for path in (
        DOC_PATH,
        WP14_DOC_PATH,
        PARENT_FIXTURE_PATH,
        WP14_FIXTURE_PATH,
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

    assert ST01_FIXTURE["work_item"] == "UAD-E19-WP15-T01-ST01"
    assert ST01_FIXTURE["issue_number"] == 1445
    assert ST01_FIXTURE["parent_work_item"] == "UAD-E19-WP15-T01"
    assert ST01_FIXTURE["parent_issue_number"] == 1424
    assert ST01_FIXTURE["epic_work_item"] == "UAD-E19-WP15"
    assert ST01_FIXTURE["epic_issue_number"] == 1402
    assert ST01_FIXTURE["deliverables"] == ["docs/agents/roles.md"]
    assert ST01_FIXTURE["synthetic_only"] is True
    assert ST01_FIXTURE["contains_real_pii_or_serials"] is False
    assert ST01_FIXTURE["operational_approval_granted"] is False
    assert ST01_FIXTURE["live_targets_allowed"] is False
    assert ST01_FIXTURE["unsafe_security_work_allowed"] is False
    assert ST01_FIXTURE["passive_discovery_only"] is True
    assert ST01_FIXTURE["compute_execution_controls_present"] is False

    self_text = Path(__file__).read_text(encoding="utf-8")
    for label, text in (
        ("roles.md", DOC_TEXT),
        ("e19-wp15-roles.json", PARENT_FIXTURE_TEXT),
        ("check_reviewer_separation.json", ST01_FIXTURE_TEXT),
        ("test_e19_wp15_st01", self_text),
    ):
        assert LOCAL_HOME_PATH_RE.search(text) is None, label
        for rx, secret_kind in SECRET_PATTERNS:
            assert rx.search(text) is None, (label, secret_kind)


def test_parent_t01_parity_and_log_schema_alignment() -> None:
    PARENT_TESTS.test_doc_parity_diagram_labels_and_pinned_inputs()
    PARENT_TESTS.test_all_relative_links_resolve_inside_repo_and_hygiene_holds()
    PARENT_TESTS.test_role_library_lint_passes_with_distinct_permitted_outputs()
    PARENT_TESTS.test_case03_reviewer_returns_findings_and_scope_limits_without_write_or_approval()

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
# 2. Reviewer separation vs single-writer workflow & role template checks
# ---------------------------------------------------------------------------


def test_reviewer_examples_match_single_writer_workflow_with_zero_write_requests() -> None:
    reviewer = next(r for r in PARENT_FIXTURE["roles"] if r["role_id"] == "role-reviewer")
    assert reviewer["role_class"] == "reviewer"
    assert reviewer["permission_ceiling"] == "review_verify_only"
    assert reviewer["write_allowance"]["can_write_source"] is False
    assert reviewer["write_allowance"]["requests_source_writes"] is False
    assert reviewer["write_allowance"]["can_approve_release"] is False

    pos = reviewer["positive_example"]
    neg = reviewer["negative_example"]
    assert pos["actor"] == "role-reviewer"
    assert pos["action"] == "return_review_findings"
    assert pos["expected_disposition"] == "accepted"
    assert pos["expected_output"] in reviewer["permitted_outputs"]
    assert neg["actor"] == "role-reviewer"
    assert neg["action"] == "write_scoped_artifact"
    assert neg["expected_disposition"] == "refused"
    assert neg["expected_reason"] == "read_only_write_refused"

    # Compare against WP14 single-writer reviewer roles
    wp14_reviewers = {
        r["role_id"]: r for r in WP14_FIXTURE["roles"] if r["role_class"] == "read_only_specialist"
    }
    assert wp14_reviewers["reviewer-tech-01"]["permission_ceiling"] == "review_verify_only"
    assert wp14_reviewers["reviewer-tech-01"]["allowed_paths"] == []
    assert wp14_reviewers["reviewer-privacy-01"]["permission_ceiling"] == "read_only"
    assert wp14_reviewers["reviewer-privacy-01"]["allowed_paths"] == []

    # Verify RS-01 end-to-end reviewer separation cycle
    rs01 = ST01_FIXTURE["reviewer_separation_contract"]["reviewer_separation_scenarios"][0]
    replay = VERIFIER.replay_fictional_case(PARENT_FIXTURE, rs01)
    assert replay["assignment_errors"] == []
    assert [r["reason"] for r in replay["results"]] == [
        "ok",
        "findings_and_scope_limits_recorded",
        "read_only_write_refused",
        "approver_authority_forbidden",
        "ok",
        "offline_verification_recorded",
        "independent_review_accepted",
        "done_signoff_recorded",
    ]
    assert replay["engine"].assignments["ASSIGN-ST01-01"]["status"] == "status::done"


def test_st01_positive_bundle_passes() -> None:
    validate_st01_bundle(
        DOC_TEXT,
        copy.deepcopy(PARENT_FIXTURE),
        copy.deepcopy(WP14_FIXTURE),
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
        copy.deepcopy(WP14_FIXTURE),
        copy.deepcopy(ST01_FIXTURE),
        copy.deepcopy(ACCESS_MATRIX),
    )


# ---------------------------------------------------------------------------
# 3. Fail-closed negative controls (NC-01..NC-27)
# ---------------------------------------------------------------------------


def _apply_negative_mutation(
    doc_text: str,
    parent_fixture: dict[str, Any],
    wp14_fixture: dict[str, Any],
    st01_fixture: dict[str, Any],
    access_matrix: dict[str, Any],
    mutation: dict[str, Any],
) -> tuple[str, dict[str, Any], dict[str, Any], dict[str, Any], dict[str, Any]]:
    target = mutation["target"]
    if target == "st01_top_level":
        st01_fixture.update(mutation["patch"])
    elif target == "pinned_input_digest":
        for pin in st01_fixture["pinned_inputs"]:
            if pin["path"] == mutation["path"]:
                pin["sha256"] = mutation["sha256"]
    elif target == "parent_role":
        for role in parent_fixture["roles"]:
            if role["role_id"] == mutation["role_id"]:
                role.pop(mutation["pop_field"])
    elif target == "parent_role_write_allowance":
        for role in parent_fixture["roles"]:
            if role["role_id"] == mutation["role_id"]:
                role["write_allowance"].update(mutation["patch"])
    elif target == "parent_role_append_output":
        for role in parent_fixture["roles"]:
            if role["role_id"] == mutation["role_id"]:
                role["permitted_outputs"].append(mutation["output_name"])
    elif target == "parent_role_negative_example":
        for role in parent_fixture["roles"]:
            if role["role_id"] == mutation["role_id"]:
                role["negative_example"].update(mutation["patch"])
    elif target == "wp14_role_ceiling":
        for role in wp14_fixture["roles"]:
            if role["role_id"] == mutation["role_id"]:
                role["permission_ceiling"] = mutation["permission_ceiling"]
    elif target == "scenario_step":
        for sc in st01_fixture["reviewer_separation_contract"]["reviewer_separation_scenarios"]:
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
    return doc_text, parent_fixture, wp14_fixture, st01_fixture, access_matrix


@pytest.mark.parametrize(
    "control",
    ST01_FIXTURE["negative_controls"],
    ids=[c["case_id"] for c in ST01_FIXTURE["negative_controls"]],
)
def test_st01_negative_controls_fail_closed(control: dict[str, Any]) -> None:
    doc_text, parent_fix, wp14_fix, st01_fix, matrix = _apply_negative_mutation(
        DOC_TEXT,
        copy.deepcopy(PARENT_FIXTURE),
        copy.deepcopy(WP14_FIXTURE),
        copy.deepcopy(ST01_FIXTURE),
        copy.deepcopy(ACCESS_MATRIX),
        control["mutation"],
    )
    with pytest.raises(ReviewerSeparationValidationError) as exc_info:
        validate_st01_bundle(doc_text, parent_fix, wp14_fix, st01_fix, matrix)
    assert exc_info.value.code == control["expected_error_code"], (
        control["case_id"],
        exc_info.value.code,
        exc_info.value.detail,
    )


def test_runtime_boundary_negative_controls_fail_closed(
    _spy_forbid_network_exec_and_sleep: list[str],
) -> None:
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

    assert _spy_forbid_network_exec_and_sleep == []
