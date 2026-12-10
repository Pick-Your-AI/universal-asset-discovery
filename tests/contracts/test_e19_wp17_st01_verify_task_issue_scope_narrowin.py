"""Offline stdlib-only ST01 contract tests for UAD-E19-WP17-T01-ST01 (#1447).

Verifies task-to-issue scope narrowing in ``docs/agents/prompts/task.md``
and ``tests/fixtures/agents/e19-wp17-task-contract.json`` against
``tests/fixtures/agents/e19-wp17-st01/verify_task_issue_scope_narrowin.json``
and the parent T01 verifier (``tests/contracts/e19_wp17_draft_unit_work_contract_templat.py``):

  - Child ``write_path_set`` strictly subsets ``parent_issue.approved_write_paths``
    while path broadening (out-of-scope paths, traversal, absolute paths) and
    permission broadening (above ``parent_issue.max_permission_ceiling`` or
    ``compute_opt_in: true``) fail closed, including in collision examples
    with ``owner_unchanged == True`` and zero write/test grants.
  - Local test commands in ``allowed_local_tests`` require non-empty
    ``required_fixtures`` subsetting ``declared_fixtures`` and emit valid
    ``cited_test_target`` entries.
  - Template snapshot evaluation accepts disjoint fixture path records and
    refuses exact, prefix, and wildcard overlapping fixture path records.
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
  - Positive controls (``PC-01``..``PC-06``) and fail-closed negative controls
    (``NC-01``..``NC-25``).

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

DOC_PATH = ROOT / "docs" / "agents" / "prompts" / "task.md"
PARENT_FIXTURE_PATH = ROOT / "tests" / "fixtures" / "agents" / "e19-wp17-task-contract.json"
PARENT_VERIFIER_PATH = ROOT / "tests" / "contracts" / "e19_wp17_draft_unit_work_contract_templat.py"
PARENT_TEST_PATH = ROOT / "tests" / "contracts" / "test_e19_wp17_draft_unit_work_contract_templat.py"
ST01_FIXTURE_PATH = (
    ROOT
    / "tests"
    / "fixtures"
    / "agents"
    / "e19-wp17-st01"
    / "verify_task_issue_scope_narrowin.json"
)
LOG_SCHEMA_PATH = ROOT / "ops" / "observability" / "log-schema.json"
ACCESS_MATRIX_PATH = ROOT / "database" / "architecture" / "storage" / "access_matrix.json"
OBS_SCHEMA_PATH = ROOT / "schemas" / "observations" / "v1.json"
DUAL_SOURCE_PATH = ROOT / "tests" / "fixtures" / "observations" / "dual-source.json"

UUID_RE = re.compile(
    r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b"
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


VERIFIER = _load_module("uad_e19_wp17_st01_parent_verifier", PARENT_VERIFIER_PATH)
PARENT_TESTS = _load_module("uad_e19_wp17_st01_parent_tests", PARENT_TEST_PATH)

DOC_TEXT = DOC_PATH.read_text(encoding="utf-8")
PARENT_FIXTURE_TEXT = PARENT_FIXTURE_PATH.read_text(encoding="utf-8")
PARENT_FIXTURE = json.loads(PARENT_FIXTURE_TEXT)
ST01_FIXTURE_TEXT = ST01_FIXTURE_PATH.read_text(encoding="utf-8")
ST01_FIXTURE = json.loads(ST01_FIXTURE_TEXT)
LOG_SCHEMA = json.loads(LOG_SCHEMA_PATH.read_text(encoding="utf-8"))
ACCESS_MATRIX = json.loads(ACCESS_MATRIX_PATH.read_text(encoding="utf-8"))
OBS_SCHEMA = json.loads(OBS_SCHEMA_PATH.read_text(encoding="utf-8"))
DUAL_SOURCE = json.loads(DUAL_SOURCE_PATH.read_text(encoding="utf-8"))
SPEC = PARENT_FIXTURE["contract_fields_spec"]


class ScopeNarrowingValidationError(AssertionError):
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


def _check_scenario_parent_within_canonical_bounds(
    sid: str,
    parent: Any,
    canonical: dict[str, Any],
    ranks: dict[str, int],
) -> None:
    """A scenario may narrow its parent issue, never replace or widen the canonical bounds.

    The scenario's ``parent_issue`` is the authority the child task is checked
    against, so it must name the canonical parent issue, approve only write paths
    that the canonical parent approves, and keep a permission ceiling at or below
    the canonical ceiling.
    """
    if not isinstance(parent, dict):
        raise ScopeNarrowingValidationError("parent_bounds_broadened", f"{sid}: parent_issue missing")
    for key in ("issue_key", "issue_ref"):
        if parent.get(key) != canonical[key]:
            raise ScopeNarrowingValidationError(
                "parent_bounds_broadened",
                f"{sid}: parent_issue.{key} {parent.get(key)!r} != canonical {canonical[key]!r}",
            )
    extra = [p for p in parent.get("approved_write_paths") or [] if p not in canonical["approved_write_paths"]]
    if extra or not parent.get("approved_write_paths"):
        raise ScopeNarrowingValidationError(
            "parent_bounds_broadened",
            f"{sid}: parent_issue.approved_write_paths outside canonical bounds: {extra!r}",
        )
    ceiling = parent.get("max_permission_ceiling")
    if ceiling not in ranks or ranks[ceiling] > ranks[canonical["max_permission_ceiling"]]:
        raise ScopeNarrowingValidationError(
            "parent_bounds_broadened",
            f"{sid}: parent_issue.max_permission_ceiling {ceiling!r} above canonical "
            f"{canonical['max_permission_ceiling']!r}",
        )


def _validate_scope_narrowing_contract(
    doc_text: str,
    parent_fixture: dict[str, Any],
    st01_fixture: dict[str, Any],
) -> None:
    """Validate doc parity, collision/broadening refusal scenarios, and snapshot path records."""
    contract = st01_fixture["scope_narrowing_contract"]
    if contract["required_doc_section_heading"] not in doc_text:
        raise ScopeNarrowingValidationError(
            "doc_parity_mismatch",
            "docs/agents/prompts/task.md lacks required ST01 scope-narrowing section",
        )
    doc_errors = VERIFIER.verify_doc_parity(doc_text, parent_fixture)
    if doc_errors:
        raise ScopeNarrowingValidationError("doc_parity_mismatch", "; ".join(doc_errors))

    rule_rows = VERIFIER.parse_markdown_table(doc_text, "scope-narrowing-rules")
    doc_rule_ids = [row["Rule ID"] for row in rule_rows]
    if doc_rule_ids != contract["required_rule_ids"]:
        raise ScopeNarrowingValidationError(
            "doc_parity_mismatch",
            f"rule IDs {doc_rule_ids!r} != {contract['required_rule_ids']!r}",
        )

    spec = parent_fixture["contract_fields_spec"]
    canonical_parent = contract["parent_issue_bounds"]
    # Grade parent ceilings with the same table render_unit_of_work_contract uses.
    ranks = spec.get("permission_ceiling_ranks", VERIFIER.DEFAULT_CEILING_RANKS)
    for sc in contract["collision_and_broadening_scenarios"]:
        sid = sc["scenario_id"]
        _check_scenario_parent_within_canonical_bounds(sid, sc["task"].get("parent_issue"), canonical_parent, ranks)
        rendered = VERIFIER.render_unit_of_work_contract(
            sc["task"],
            active_leases=sc.get("active_leases", ()),
            spec=spec,
        )
        expected_disp = sc["expected_disposition"]
        if rendered["disposition"] != expected_disp:
            code = (
                "collision_broadening_not_refused"
                if sid.startswith("SN-02") or sid.startswith("SN-03")
                else "scope_scenario_mismatch"
            )
            raise ScopeNarrowingValidationError(
                code,
                f"{sid}: disposition {rendered['disposition']!r} != {expected_disp!r}",
            )
        if rendered["reason"] != sc["expected_reason"]:
            raise ScopeNarrowingValidationError(
                "scope_scenario_mismatch",
                f"{sid}: reason {rendered['reason']!r} != {sc['expected_reason']!r}",
            )
        if rendered["owner_unchanged"] is not sc["expected_owner_unchanged"]:
            raise ScopeNarrowingValidationError(
                "scope_scenario_mismatch",
                f"{sid}: owner_unchanged {rendered['owner_unchanged']!r} != {sc['expected_owner_unchanged']!r}",
            )
        if expected_disp == "accepted":
            if rendered["granted_write_paths"] != sc["expected_granted_write_paths"]:
                raise ScopeNarrowingValidationError(
                    "scope_scenario_mismatch",
                    f"{sid}: granted_write_paths mismatch",
                )
            if rendered["cited_test_targets"] != sc["expected_cited_test_targets"]:
                raise ScopeNarrowingValidationError(
                    "scope_scenario_mismatch",
                    f"{sid}: cited_test_targets mismatch",
                )
        else:
            for req_err in sc.get("expected_required_errors", []):
                if req_err not in rendered["errors"]:
                    raise ScopeNarrowingValidationError(
                        "collision_broadening_not_refused",
                        f"{sid}: missing expected error {req_err!r} in {rendered['errors']!r}",
                    )
            if (
                rendered["granted_write_paths"]
                or rendered["granted_tests"]
                or rendered["cited_test_targets"]
                or rendered["rendered_contract"] is not None
            ):
                raise ScopeNarrowingValidationError(
                    "collision_broadening_not_refused",
                    f"{sid}: refused collision task leaked write/test grants",
                )

    snap_cfg = contract["snapshot_path_records"]
    base_task = contract["collision_and_broadening_scenarios"][0]["task"]
    disjoint_res = VERIFIER.evaluate_fixture_path_snapshot(
        snap_cfg["disjoint_records"],
        base_task_template=base_task,
        spec=spec,
    )
    if disjoint_res["all_accepted"] is not snap_cfg["expected_disjoint_all_accepted"]:
        raise ScopeNarrowingValidationError(
            "snapshot_path_mismatch",
            "disjoint fixture path records did not all accept",
        )

    for group_name in (
        "overlapping_exact_records",
        "overlapping_prefix_records",
        "overlapping_wildcard_records",
    ):
        overlap_res = VERIFIER.evaluate_fixture_path_snapshot(
            snap_cfg[group_name],
            base_task_template=base_task,
            spec=spec,
        )
        outcomes = overlap_res["outcomes"]
        if (
            overlap_res["all_accepted"] is not False
            or len(outcomes) != 2
            or outcomes[0]["result"]["disposition"] != "accepted"
            or outcomes[1]["result"]["disposition"] != "refused"
            or outcomes[1]["result"]["reason"] != snap_cfg["expected_overlap_reason"]
            or outcomes[1]["result"]["owner_unchanged"] is not True
            or outcomes[1]["result"]["granted_write_paths"] != []
        ):
            raise ScopeNarrowingValidationError(
                "snapshot_path_mismatch",
                f"{group_name}: overlapping path snapshot failed expectation: {overlap_res!r}",
            )


def _validate_three_collections_and_passive_boundary(st01_fixture: dict[str, Any]) -> None:
    """Validate user_data vs catalog boundaries and passive-only constraints."""
    tc = st01_fixture["three_collections_and_passive_boundary"]
    if tuple(tc.get("required_collections", ())) != REQUIRED_COLLECTIONS:
        raise ScopeNarrowingValidationError(
            "three_collections_mismatch",
            f"unexpected collections {tc.get('required_collections')!r}",
        )
    if tc.get("passive_discovery_only") is not True or tc.get("compute_opt_in_default") is not False:
        raise ScopeNarrowingValidationError(
            "compute_opt_in_required",
            "passive_discovery_only must be True and compute_opt_in_default must be False",
        )

    sample = tc["sample_observation"]
    if not (set(OBS_SCHEMA["required"]) <= set(sample.keys())):
        raise ScopeNarrowingValidationError(
            "observation_schema_mismatch",
            "sample_observation missing required v1 schema fields",
        )
    if sample.get("catalog_id") is not None or sample.get("match_confidence") is not None:
        raise ScopeNarrowingValidationError(
            "unverified_field_fabricated",
            "unmatched sample_observation must keep catalog_id and match_confidence null",
        )

    ok = VERIFIER.validate_collection_and_compute_boundary("user_data", sample, compute_opt_in=False)
    if ok != {"disposition": "accepted", "reason": "ok", "target_collection": "user_data"}:
        raise ScopeNarrowingValidationError(
            "three_collections_mismatch",
            f"user_data passive boundary check failed: {ok!r}",
        )

    for catalog in ("hardware_catalog", "software_catalog"):
        leak = VERIFIER.validate_collection_and_compute_boundary(catalog, sample, compute_opt_in=False)
        if leak.get("disposition") != "refused" or leak.get("reason") != "catalog_unit_leak_refused":
            raise ScopeNarrowingValidationError(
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
                raise ScopeNarrowingValidationError(
                    "unbounded_label_cardinality",
                    f"{evt_id} uses forbidden/unbounded label key {key!r}",
                )
            if key in allowed_enums and val not in allowed_enums[key]:
                raise ScopeNarrowingValidationError(
                    "undeclared_label_value",
                    f"{evt_id} label {key}={val!r} outside bounded enum",
                )
        if set(labels.keys()) != allowed_label_keys:
            raise ScopeNarrowingValidationError(
                "unbounded_label_cardinality",
                f"{evt_id} label key set mismatch",
            )

        msg = evt.get("message", "")
        if not line_re.fullmatch(msg):
            raise ScopeNarrowingValidationError(
                "multiline_or_unscrubbed_message",
                f"{evt_id} message violates single-line scrubbed regex",
            )
        if UUID_RE.search(msg) or VERIFIER.LOCAL_HOME_PATH_RE.search(msg):
            raise ScopeNarrowingValidationError(
                "multiline_or_unscrubbed_message",
                f"{evt_id} message leaks raw UUID or local path",
            )
        for marker in forbidden_markers:
            if marker in msg:
                raise ScopeNarrowingValidationError(
                    "multiline_or_unscrubbed_message",
                    f"{evt_id} message leaks forbidden marker {marker!r}",
                )
        for rx, secret_label in SECRET_PATTERNS:
            if rx.search(msg):
                raise ScopeNarrowingValidationError(
                    "multiline_or_unscrubbed_message",
                    f"{evt_id} message leaks secret pattern {secret_label}",
                )

        audit_ref = evt.get("audit_ref")
        boundary = evt.get("collection_boundary")
        if not isinstance(audit_ref, str) or ".." in audit_ref or not audit_ref_re.fullmatch(audit_ref):
            raise ScopeNarrowingValidationError(
                "invalid_audit_ref",
                f"{evt_id} invalid audit_ref {audit_ref!r}",
            )
        if boundary != "user_data_ref_only":
            raise ScopeNarrowingValidationError(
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
        raise ScopeNarrowingValidationError(
            "per_tenant_backup_schedule_forbidden",
            "4A requires single_platform_schedule",
        )
    if four_a.get("per_tenant_backup_schedules_allowed") is not False:
        raise ScopeNarrowingValidationError(
            "per_tenant_backup_schedule_forbidden",
            "per_tenant_backup_schedules_allowed must be False",
        )
    if four_a.get("tombstone_storage_schema") != "user_data":
        raise ScopeNarrowingValidationError(
            "tombstone_schema_violation",
            "tombstones must remain in user_data",
        )
    if tuple(four_a.get("covered_schemas", ())) != REQUIRED_COLLECTIONS:
        raise ScopeNarrowingValidationError(
            "three_collections_mismatch",
            "4A backup coverage must match three collections",
        )

    for rec in four_a.get("reconciliation_records", []):
        computed = _reconcile_4a_record(rec)
        expected = rec.get("expected_disposition")
        if computed != expected:
            if rec.get("active_legal_hold") is True and expected != "held":
                raise ScopeNarrowingValidationError(
                    "legal_hold_precedence_violated",
                    f"{rec.get('record_id')} legal hold overridden by {expected!r}",
                )
            if rec.get("tombstoned") is True and expected == "kept":
                raise ScopeNarrowingValidationError(
                    "tombstone_resurrection_forbidden",
                    f"{rec.get('record_id')} tombstoned record resurrected as kept",
                )
            raise ScopeNarrowingValidationError(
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
            raise ScopeNarrowingValidationError(
                "competing_writer_refused",
                f"{schema_name} must have exactly one writer, got {writers!r}",
            )
        writer_role = writers[0]
        if writer_role != expected_schema_writer.get(schema_name):
            raise ScopeNarrowingValidationError(
                "catalog_writer_boundary_violation",
                f"{schema_name} writer {writer_role!r} violates one-writer schema boundary",
            )
        role_grants = grants.get(writer_role, {})
        for tbl in writer_spec.get("allowed_tables", []):
            if tbl not in role_grants:
                raise ScopeNarrowingValidationError(
                    "missing_writer_grant",
                    f"{writer_role} missing grant on {tbl}",
                )
        for granted_tbl in role_grants:
            if not granted_tbl.startswith(f"{schema_name}."):
                raise ScopeNarrowingValidationError(
                    "cross_schema_writer_violation",
                    f"{writer_role} granted write outside {schema_name}: {granted_tbl}",
                )

    for ro_role in ow["read_only_roles"]:
        for tbl, ops in grants.get(ro_role, {}).items():
            write_ops = [op for op in ops if op != "SELECT"]
            if write_ops:
                raise ScopeNarrowingValidationError(
                    "reader_write_violation",
                    f"read-only role {ro_role} granted {write_ops!r} on {tbl}",
                )

    seen_artifacts: set[str] = set()
    for lease in ow["artifact_writer_leases"]:
        lease_id = lease.get("lease_id", "<unknown>")
        artifact = lease.get("artifact_path", "")
        if artifact in seen_artifacts:
            raise ScopeNarrowingValidationError(
                "overlapping_artifact_scope",
                f"duplicate lease on {artifact}",
            )
        seen_artifacts.add(artifact)
        writers = lease.get("assigned_writers", [])
        if len(writers) != 1:
            raise ScopeNarrowingValidationError(
                "competing_writer_refused",
                f"{lease_id} must have exactly one writer",
            )
        if lease.get("reviewer") == writers[0]:
            raise ScopeNarrowingValidationError(
                "self_review_forbidden",
                f"{lease_id} reviewer equals writer {writers[0]!r}",
            )


def validate_st01_bundle(
    doc_text: str,
    parent_fixture: dict[str, Any],
    st01_fixture: dict[str, Any],
    access_matrix: dict[str, Any],
) -> None:
    """Validate the complete ST01 scope-narrowing verification bundle fail-closed."""
    if (
        st01_fixture.get("synthetic_only") is not True
        or st01_fixture.get("contains_real_pii_or_serials") is not False
        or st01_fixture.get("operational_approval_granted") is not False
        or st01_fixture.get("passive_discovery_only") is not True
        or st01_fixture.get("compute_execution_controls_present") is not False
    ):
        raise ScopeNarrowingValidationError(
            "non_synthetic_or_approval_violation",
            "ST01 fixture must remain synthetic-only, passive-only, and unapproved for prod",
        )

    for pin in st01_fixture.get("pinned_inputs", []):
        target = (ROOT / pin["path"]).resolve()
        if not target.is_file() or not str(target).startswith(str(ROOT)):
            raise ScopeNarrowingValidationError(
                "pinned_input_missing",
                f"pinned input missing: {pin['path']}",
            )
        actual = "sha256:" + hashlib.sha256(target.read_bytes()).hexdigest()
        if actual != pin["sha256"]:
            raise ScopeNarrowingValidationError(
                "pinned_digest_mismatch",
                f"{pin['path']}: {actual} != {pin['sha256']}",
            )

    _validate_scope_narrowing_contract(doc_text, parent_fixture, st01_fixture)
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

    assert ST01_FIXTURE["work_item"] == "UAD-E19-WP17-T01-ST01"
    assert ST01_FIXTURE["issue_number"] == 1447
    assert ST01_FIXTURE["parent_work_item"] == "UAD-E19-WP17-T01"
    assert ST01_FIXTURE["parent_issue_number"] == 1426
    assert ST01_FIXTURE["epic_work_item"] == "UAD-E19-WP17"
    assert ST01_FIXTURE["epic_issue_number"] == 1404
    assert ST01_FIXTURE["deliverables"] == ["docs/agents/prompts/task.md"]
    assert ST01_FIXTURE["synthetic_only"] is True
    assert ST01_FIXTURE["contains_real_pii_or_serials"] is False
    assert ST01_FIXTURE["operational_approval_granted"] is False
    assert ST01_FIXTURE["passive_discovery_only"] is True
    assert ST01_FIXTURE["compute_execution_controls_present"] is False

    self_text = Path(__file__).read_text(encoding="utf-8")
    for label, text in (
        ("task.md", DOC_TEXT),
        ("e19-wp17-task-contract.json", PARENT_FIXTURE_TEXT),
        ("verify_task_issue_scope_narrowin.json", ST01_FIXTURE_TEXT),
        ("test_e19_wp17_st01", self_text),
    ):
        assert VERIFIER.LOCAL_HOME_PATH_RE.search(text) is None, label
        for rx, secret_kind in SECRET_PATTERNS:
            assert rx.search(text) is None, (label, secret_kind)


def test_parent_t01_parity_and_log_schema_alignment() -> None:
    PARENT_TESTS.test_doc_parity_and_pinned_inputs_match_disk()
    PARENT_TESTS.test_all_relative_links_resolve_and_hygiene_holds()
    PARENT_TESTS.test_snap03_path_broadening_outside_parent_scope_fails_closed()
    PARENT_TESTS.test_snap04_permission_broadening_and_compute_enable_fail_closed()
    PARENT_TESTS.test_snap05_disjoint_vs_overlapping_fixture_path_snapshots()
    PARENT_TESTS.test_snap06_undeclared_fixtures_missing_citations_and_mutable_refs_fail_closed()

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
# 2. Scope narrowing, collision broadening refusal, and snapshot path tests
# ---------------------------------------------------------------------------


def test_st01_collision_and_broadening_scenarios() -> None:
    scenarios = ST01_FIXTURE["scope_narrowing_contract"]["collision_and_broadening_scenarios"]
    assert [s["scenario_id"] for s in scenarios] == [
        "SN-01-NARROWED-CHILD-ACCEPTED",
        "SN-02-COLLISION-PATH-BROADENING-REFUSED",
        "SN-03-COLLISION-PERM-BROADENING-REFUSED",
    ]

    for sc in scenarios:
        rendered = VERIFIER.render_unit_of_work_contract(
            sc["task"],
            active_leases=sc.get("active_leases", ()),
            spec=SPEC,
        )
        assert rendered["disposition"] == sc["expected_disposition"], sc["scenario_id"]
        assert rendered["reason"] == sc["expected_reason"], sc["scenario_id"]
        assert rendered["owner_unchanged"] is sc["expected_owner_unchanged"], sc["scenario_id"]
        if sc["expected_disposition"] == "accepted":
            assert rendered["granted_write_paths"] == sc["expected_granted_write_paths"]
            assert rendered["cited_test_targets"] == sc["expected_cited_test_targets"]
            assert rendered["rendered_contract"] is not None
        else:
            for expected_err in sc["expected_required_errors"]:
                assert expected_err in rendered["errors"], (sc["scenario_id"], expected_err)
            assert rendered["granted_write_paths"] == []
            assert rendered["granted_tests"] == []
            assert rendered["cited_test_targets"] == []
            assert rendered["rendered_contract"] is None


def test_st01_disjoint_and_overlapping_snapshot_path_records() -> None:
    snap_cfg = ST01_FIXTURE["scope_narrowing_contract"]["snapshot_path_records"]
    base_task = ST01_FIXTURE["scope_narrowing_contract"]["collision_and_broadening_scenarios"][0]["task"]

    disjoint = VERIFIER.evaluate_fixture_path_snapshot(
        snap_cfg["disjoint_records"],
        base_task_template=base_task,
        spec=SPEC,
    )
    assert disjoint["all_accepted"] is True
    assert [o["result"]["granted_write_paths"][0] for o in disjoint["outcomes"]] == [
        "docs/agents/prompts/synthetic-part-1.md",
        "docs/agents/prompts/synthetic-part-2.md",
        "docs/agents/prompts/nested/synthetic-part-3.md",
    ]

    for group_name in (
        "overlapping_exact_records",
        "overlapping_prefix_records",
        "overlapping_wildcard_records",
    ):
        overlap = VERIFIER.evaluate_fixture_path_snapshot(
            snap_cfg[group_name],
            base_task_template=base_task,
            spec=SPEC,
        )
        assert overlap["all_accepted"] is False, group_name
        assert overlap["outcomes"][0]["result"]["disposition"] == "accepted", group_name
        second = overlap["outcomes"][1]["result"]
        assert second["disposition"] == "refused", group_name
        assert second["reason"] == "overlapping_write_path_refused", group_name
        assert second["owner_unchanged"] is True, group_name
        assert second["granted_write_paths"] == [], group_name
        assert second["granted_tests"] == [], group_name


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
# 3. Fail-closed negative controls (NC-01..NC-25) and runtime boundary checks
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
    elif target == "doc_text_replace":
        doc_text = doc_text.replace(mutation["old"], mutation["new"])
    elif target == "scenario_task":
        for sc in st01_fixture["scope_narrowing_contract"]["collision_and_broadening_scenarios"]:
            if sc["scenario_id"] == mutation["scenario_id"]:
                sc["task"].update(mutation["patch"])
    elif target == "scenario_expectation":
        for sc in st01_fixture["scope_narrowing_contract"]["collision_and_broadening_scenarios"]:
            if sc["scenario_id"] == mutation["scenario_id"]:
                sc.update(mutation["patch"])
    elif target == "scenario_test":
        for sc in st01_fixture["scope_narrowing_contract"]["collision_and_broadening_scenarios"]:
            if sc["scenario_id"] == mutation["scenario_id"]:
                sc["task"]["allowed_local_tests"][mutation["test_index"]].update(mutation["patch"])
    elif target == "snapshot_disjoint_record":
        idx = mutation["record_index"]
        st01_fixture["scope_narrowing_contract"]["snapshot_path_records"]["disjoint_records"][idx].update(
            mutation["patch"]
        )
    elif target == "snapshot_overlap_record":
        grp = mutation["group"]
        idx = mutation["record_index"]
        st01_fixture["scope_narrowing_contract"]["snapshot_path_records"][grp][idx].update(
            mutation["patch"]
        )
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
    with pytest.raises(ScopeNarrowingValidationError) as exc_info:
        validate_st01_bundle(doc_text, parent_fix, st01_fix, matrix)
    assert exc_info.value.code == control["expected_error_code"], (
        control["case_id"],
        exc_info.value.code,
        exc_info.value.detail,
    )


def test_runtime_scope_and_collection_negative_controls_fail_closed() -> None:
    base_task = copy.deepcopy(
        ST01_FIXTURE["scope_narrowing_contract"]["collision_and_broadening_scenarios"][0]["task"]
    )

    # Child path outside parent approved_write_paths fails closed
    broad_path = copy.deepcopy(base_task)
    broad_path["write_path_set"] = ["docs/agents/orchestration.md"]
    broad_path["expected_evidence"]["required_artifacts"] = ["docs/agents/orchestration.md"]
    res_path = VERIFIER.render_unit_of_work_contract(broad_path, spec=SPEC)
    assert res_path["disposition"] == "refused"
    assert res_path["reason"] == "path_broadening_refused"

    # Permission broadening above parent max_permission_ceiling fails closed
    broad_perm = copy.deepcopy(base_task)
    broad_perm["permission_ceiling"] = "orchestrator_dispatch_only"
    res_perm = VERIFIER.render_unit_of_work_contract(broad_perm, spec=SPEC)
    assert res_perm["disposition"] == "refused"
    assert res_perm["reason"] == "permission_broadening_refused"

    # Test command missing required_fixtures or citing undeclared fixture fails closed
    no_fix = copy.deepcopy(base_task)
    no_fix["allowed_local_tests"][0]["required_fixtures"] = []
    res_no_fix = VERIFIER.render_unit_of_work_contract(no_fix, spec=SPEC)
    assert res_no_fix["disposition"] == "refused"
    assert res_no_fix["reason"] == "missing_fixture_citation"

    undeclared_fix = copy.deepcopy(base_task)
    undeclared_fix["allowed_local_tests"][0]["required_fixtures"] = [
        "tests/fixtures/agents/undeclared-other.json"
    ]
    res_undeclared = VERIFIER.render_unit_of_work_contract(undeclared_fix, spec=SPEC)
    assert res_undeclared["disposition"] == "refused"
    assert res_undeclared["reason"] == "undeclared_fixture_refused"

    # Three-collection and passive-discovery runtime boundaries
    sample = copy.deepcopy(ST01_FIXTURE["three_collections_and_passive_boundary"]["sample_observation"])
    assert sample == DUAL_SOURCE[0]
    for catalog in ("hardware_catalog", "software_catalog"):
        res = VERIFIER.validate_collection_and_compute_boundary(catalog, sample, compute_opt_in=False)
        assert res["disposition"] == "refused"
        assert res["reason"] == "catalog_unit_leak_refused"

    workload_sample = copy.deepcopy(sample)
    workload_sample["raw_value"]["run_workload"] = True
    assert VERIFIER.validate_collection_and_compute_boundary(
        "user_data", workload_sample, compute_opt_in=False
    ) == {"disposition": "refused", "reason": "compute_opt_in_required"}
    assert VERIFIER.validate_collection_and_compute_boundary(
        "user_data", sample, compute_opt_in=True
    ) == {"disposition": "refused", "reason": "compute_opt_in_required"}
