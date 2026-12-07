"""Offline stdlib-only ST01 contract tests for UAD-E19-WP10-T01-ST01 (#1440).

Verifies rollback baseline anchors and environment-marker scratch isolation in
``docs/runbooks/deploy.md`` and ``ops/deployment/e19_wp10_write_repeatable_staged_rollout.py``
against ``tests/fixtures/architecture/e19-wp10-st01/verify_rollback_environment_mark.json``:

  - Explicit pre-promotion rollback baseline: exact ``previous_release_id``,
    pinned ``last_compatible_image`` (``@sha256:...``), ``last_compatible_migration``,
    explicit ``migration_recovery_choice``, verified disposable backup/recovery point,
    and isolated ``uad_restore_test_*`` target.
  - Environment-marker dry-run against fixture namespace (``uad-staging-fixture``
    and ``uad-scratch-lab-01``) asserting all 9 selectors resolve to ``scratch``
    and fail closed on any production target (``STOP-ENV-NOT-SCRATCH`` / ``not_supported``).
  - Parent T01 verifier parity: ``verify_runbook_parity``, ``verify_all``,
    clean rollout receipt, and blocked incompatible-migration receipt.
  - Bounded-cardinality labels (closed enum sets aligned with
    ``ops/observability/log-schema.json``; zero unit/tenant/device keys) and
    single-line scrubbed messages (<=256 chars, no newlines/UUIDs/markers).
  - Restricted lineage isolation via opaque ``auditref://user_data/...`` tokens
    with ``collection_boundary == "user_data_ref_only"``.
  - 4A retention tombstone & legal-hold precedence on a single platform backup
    schedule (``legal_hold > tombstone > expired_ttl > kept``).
  - One-writer boundaries across ``user_data``, ``hardware_catalog``, and
    ``software_catalog`` pinned to ``database/architecture/storage/access_matrix.json``
    and ``deploy/postgres/access_matrix.json``, plus single-writer artifact leases
    with independent reviewers.
  - Fail-closed negative controls (``NC-01``..``NC-28``).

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

RUNBOOK_PATH = ROOT / "docs" / "runbooks" / "deploy.md"
PARENT_VERIFIER_PATH = (
    ROOT / "ops" / "deployment" / "e19_wp10_write_repeatable_staged_rollout.py"
)
PARENT_MARKERS_PATH = (
    ROOT / "tests" / "fixtures" / "release" / "e19-wp10" / "environment-markers-dry-run.json"
)
PARENT_CLEAN_RECEIPT_PATH = (
    ROOT / "tests" / "fixtures" / "release" / "e19-wp10" / "clean-rollout-receipt.json"
)
PARENT_BLOCKED_RECEIPT_PATH = (
    ROOT / "tests" / "fixtures" / "release" / "e19-wp10" / "incompatible-migration-receipt.json"
)
ST01_FIXTURE_PATH = (
    ROOT
    / "tests"
    / "fixtures"
    / "architecture"
    / "e19-wp10-st01"
    / "verify_rollback_environment_mark.json"
)
ACCESS_MATRIX_PATH = ROOT / "database" / "architecture" / "storage" / "access_matrix.json"
DEPLOY_ACCESS_MATRIX_PATH = ROOT / "deploy" / "postgres" / "access_matrix.json"
LOG_SCHEMA_PATH = ROOT / "ops" / "observability" / "log-schema.json"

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


def _load_parent_verifier() -> Any:
    """Load parent T01 verifier with a unique sys.modules key registered before exec_module."""
    mod_name = "uad_e19_wp10_st01_parent_verifier"
    existing = sys.modules.get(mod_name)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(mod_name, PARENT_VERIFIER_PATH)
    assert spec is not None and spec.loader is not None, PARENT_VERIFIER_PATH
    mod = importlib.util.module_from_spec(spec)
    sys.modules[mod_name] = mod
    spec.loader.exec_module(mod)
    return mod


PARENT = _load_parent_verifier()
RUNBOOK_TEXT = RUNBOOK_PATH.read_text(encoding="utf-8")
ST01_FIXTURE_TEXT = ST01_FIXTURE_PATH.read_text(encoding="utf-8")
ST01_FIXTURE = json.loads(ST01_FIXTURE_TEXT)
ACCESS_MATRIX = json.loads(ACCESS_MATRIX_PATH.read_text(encoding="utf-8"))
DEPLOY_ACCESS_MATRIX = json.loads(DEPLOY_ACCESS_MATRIX_PATH.read_text(encoding="utf-8"))
LOG_SCHEMA = json.loads(LOG_SCHEMA_PATH.read_text(encoding="utf-8"))


class RollbackEnvironmentMarkError(ValueError):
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


def _validate_baseline_guards(st01_fixture: dict[str, Any]) -> None:
    if (
        st01_fixture.get("synthetic_only") is not True
        or st01_fixture.get("contains_real_pii_or_serials") is not False
        or st01_fixture.get("operational_approval_granted") is not False
        or st01_fixture.get("implicit_approval_allowed") is not False
        or st01_fixture.get("passive_discovery_only") is not True
        or st01_fixture.get("compute_opt_in_default") is not False
    ):
        raise RollbackEnvironmentMarkError(
            "non_synthetic_or_approval_violation",
            "ST01 fixture must remain synthetic-only, PII-free, passive-only, and unapproved",
        )


def _validate_rollback_and_env_contract(
    doc_text: str, st01_fixture: dict[str, Any]
) -> None:
    contract = st01_fixture["rollback_and_environment_contract"]
    if tuple(contract.get("three_collections", ())) != REQUIRED_COLLECTIONS:
        raise RollbackEnvironmentMarkError(
            "three_collections_mismatch",
            f"unexpected collections {contract.get('three_collections')!r}",
        )

    for required_term in (
        "UAD-E19-WP10-T01-ST01",
        "last_compatible_image",
        "last_compatible_migration",
        "migration_recovery_choice",
        "STOP-ENV-NOT-SCRATCH",
        "STOP-MISSING-ROLLBACK-CHOICE",
        "operational_approval_granted: false",
    ):
        if required_term not in doc_text:
            raise RollbackEnvironmentMarkError(
                "runbook_missing_term",
                f"docs/runbooks/deploy.md missing required term {required_term!r}",
            )

    recovery_choices = set(contract.get("required_recovery_choices", ()))
    anchors = contract.get("pre_promotion_rollback_anchors", [])
    if not anchors:
        raise RollbackEnvironmentMarkError(
            "missing_rollback_choice", "pre_promotion_rollback_anchors is empty"
        )
    seen_choices: set[str] = set()
    for anchor in anchors:
        aid = anchor.get("anchor_id", "<unknown>")
        if not anchor.get("previous_release_id"):
            raise RollbackEnvironmentMarkError(
                "missing_rollback_choice", f"{aid} missing previous_release_id"
            )
        last_img = str(anchor.get("last_compatible_image", ""))
        if not PARENT.IMAGE_WITH_DIGEST_RE.fullmatch(last_img) or ":latest" in last_img.lower():
            raise RollbackEnvironmentMarkError(
                "unpinned_rollback_image",
                f"{aid} last_compatible_image {last_img!r} must include @sha256:<64-hex>",
            )
        if not anchor.get("last_compatible_migration"):
            raise RollbackEnvironmentMarkError(
                "missing_rollback_migration", f"{aid} missing last_compatible_migration"
            )
        if not PARENT.SHA256_RE.fullmatch(str(anchor.get("last_compatible_migration_digest", ""))):
            raise RollbackEnvironmentMarkError(
                "missing_rollback_migration", f"{aid} invalid last_compatible_migration_digest"
            )
        choice = anchor.get("migration_recovery_choice")
        if choice not in recovery_choices or choice not in PARENT.RECOVERY_CHOICES:
            raise RollbackEnvironmentMarkError(
                "missing_rollback_choice",
                f"{aid} invalid migration_recovery_choice {choice!r}",
            )
        seen_choices.add(choice)
        if anchor.get("recorded_before_promotion") is not True:
            raise RollbackEnvironmentMarkError(
                "missing_rollback_choice", f"{aid} must be recorded before promotion"
            )
        backup = anchor.get("backup") or {}
        if backup.get("verified") is not True or backup.get("disposable") is not True:
            raise RollbackEnvironmentMarkError(
                "unverified_recovery_baseline", f"{aid} backup must be verified and disposable"
            )
        if not PARENT.SHA256_RE.fullmatch(str(backup.get("backup_digest", ""))):
            raise RollbackEnvironmentMarkError(
                "unverified_recovery_baseline", f"{aid} missing/invalid backup_digest"
            )
        rp = anchor.get("recovery_point") or {}
        if rp.get("verified") is not True or not rp.get("recovery_point_id") or not rp.get("lsn"):
            raise RollbackEnvironmentMarkError(
                "unverified_recovery_baseline", f"{aid} unverified recovery_point"
            )
        restore_target = str(anchor.get("isolated_restore_target", ""))
        if not PARENT.ISOLATED_TARGET_RE.fullmatch(restore_target):
            raise RollbackEnvironmentMarkError(
                "non_isolated_restore_target",
                f"{aid} isolated_restore_target {restore_target!r} must match uad_restore_test_*",
            )
    if seen_choices != recovery_choices:
        raise RollbackEnvironmentMarkError(
            "missing_rollback_choice",
            f"anchors missing recovery choices: {sorted(recovery_choices - seen_choices)}",
        )

    marker_cases = contract.get("environment_marker_cases", [])
    if not marker_cases:
        raise RollbackEnvironmentMarkError(
            "production_target_forbidden", "environment_marker_cases is empty"
        )
    for case in marker_cases:
        res = PARENT.dry_run_environment_markers(case)
        if not res["valid"] or not res["all_resolved_to_scratch"] or res["production_targeted"]:
            raise RollbackEnvironmentMarkError(
                "production_target_forbidden",
                f"{case.get('case_id')} failed scratch dry-run: {res['findings']}",
            )


def _validate_logging_and_auditref(st01_fixture: dict[str, Any]) -> None:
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
                raise RollbackEnvironmentMarkError(
                    "unbounded_label_cardinality",
                    f"{evt_id} uses forbidden/unbounded label key {key!r}",
                )
            if key in allowed_enums and val not in allowed_enums[key]:
                raise RollbackEnvironmentMarkError(
                    "undeclared_label_value",
                    f"{evt_id} label {key}={val!r} outside bounded enum",
                )
        if set(labels.keys()) != allowed_label_keys:
            raise RollbackEnvironmentMarkError(
                "unbounded_label_cardinality", f"{evt_id} label key set mismatch"
            )

        msg = evt.get("message", "")
        if not line_re.fullmatch(msg):
            raise RollbackEnvironmentMarkError(
                "multiline_or_unscrubbed_message",
                f"{evt_id} message violates single-line scrubbed regex",
            )
        if UUID_RE.search(msg) or LOCAL_HOME_PATH_RE.search(msg):
            raise RollbackEnvironmentMarkError(
                "multiline_or_unscrubbed_message",
                f"{evt_id} message leaks raw UUID or local path",
            )
        for marker in forbidden_markers:
            if marker in msg:
                raise RollbackEnvironmentMarkError(
                    "multiline_or_unscrubbed_message",
                    f"{evt_id} message leaks forbidden marker {marker!r}",
                )
        for rx, secret_label in SECRET_PATTERNS:
            if rx.search(msg):
                raise RollbackEnvironmentMarkError(
                    "multiline_or_unscrubbed_message",
                    f"{evt_id} message leaks secret pattern {secret_label}",
                )

        audit_ref = evt.get("audit_ref")
        boundary = evt.get("collection_boundary")
        if audit_ref is not None:
            if (
                not isinstance(audit_ref, str)
                or ".." in audit_ref
                or not audit_ref_re.fullmatch(audit_ref)
            ):
                raise RollbackEnvironmentMarkError(
                    "invalid_audit_ref", f"{evt_id} invalid audit_ref {audit_ref!r}"
                )
            if boundary != "user_data_ref_only":
                raise RollbackEnvironmentMarkError(
                    "collection_boundary_mismatch",
                    f"{evt_id} collection_boundary {boundary!r} != 'user_data_ref_only'",
                )


def _validate_four_a_precedence(st01_fixture: dict[str, Any]) -> None:
    four_a = st01_fixture["four_a_retention_tombstone_precedence"]
    if four_a.get("backup_schedule_mode") != "single_platform_schedule":
        raise RollbackEnvironmentMarkError(
            "per_tenant_backup_schedule_forbidden",
            "4A requires single_platform_schedule",
        )
    if four_a.get("per_tenant_backup_schedules_allowed") is not False:
        raise RollbackEnvironmentMarkError(
            "per_tenant_backup_schedule_forbidden",
            "per_tenant_backup_schedules_allowed must be False",
        )
    if four_a.get("tombstone_storage_schema") != "user_data":
        raise RollbackEnvironmentMarkError(
            "tombstone_schema_violation", "tombstones must remain in user_data"
        )
    if tuple(four_a.get("covered_schemas", ())) != REQUIRED_COLLECTIONS:
        raise RollbackEnvironmentMarkError(
            "three_collections_mismatch", "4A backup coverage must match three collections"
        )

    for rec in four_a.get("reconciliation_records", []):
        computed = _reconcile_4a_record(rec)
        expected = rec.get("expected_disposition")
        if computed != expected:
            if rec.get("active_legal_hold") is True and expected != "held":
                raise RollbackEnvironmentMarkError(
                    "legal_hold_precedence_violated",
                    f"{rec.get('record_id')} legal hold overridden by {expected!r}",
                )
            if rec.get("tombstoned") is True and expected == "kept":
                raise RollbackEnvironmentMarkError(
                    "tombstone_resurrection_forbidden",
                    f"{rec.get('record_id')} tombstoned record resurrected as kept",
                )
            raise RollbackEnvironmentMarkError(
                "four_a_reconciliation_mismatch",
                f"{rec.get('record_id')} computed {computed!r} != {expected!r}",
            )


def _validate_one_writer_boundaries(
    st01_fixture: dict[str, Any],
    access_matrix: dict[str, Any],
    deploy_matrix: dict[str, Any],
) -> None:
    ow = st01_fixture["one_writer_boundaries"]
    expected_schema_writer = {
        "user_data": "uad_ingest_writer",
        "hardware_catalog": "uad_hw_catalog_writer",
        "software_catalog": "uad_sw_catalog_writer",
    }
    grants = access_matrix.get("grants", {})
    deploy_grants = deploy_matrix.get("grants", {})

    for schema_name, writer_spec in ow["schema_writers"].items():
        writers = writer_spec.get("assigned_writers", [])
        if len(writers) != 1:
            raise RollbackEnvironmentMarkError(
                "competing_writer_refused",
                f"{schema_name} must have exactly one writer, got {writers!r}",
            )
        writer_role = writers[0]
        if writer_role != expected_schema_writer.get(schema_name):
            raise RollbackEnvironmentMarkError(
                "catalog_writer_boundary_violation",
                f"{schema_name} writer {writer_role!r} violates one-writer schema boundary",
            )
        for matrix_label, matrix_grants in (
            ("storage_access_matrix", grants),
            ("deploy_access_matrix", deploy_grants),
        ):
            role_grants = matrix_grants.get(writer_role, {})
            for tbl in writer_spec.get("allowed_tables", []):
                if tbl not in role_grants:
                    raise RollbackEnvironmentMarkError(
                        "missing_writer_grant",
                        f"{writer_role} missing grant on {tbl} in {matrix_label}",
                    )
            for granted_tbl in role_grants:
                if not granted_tbl.startswith(f"{schema_name}."):
                    raise RollbackEnvironmentMarkError(
                        "cross_schema_writer_violation",
                        f"{writer_role} granted write outside {schema_name} in {matrix_label}: {granted_tbl}",
                    )

    for ro_role in ow["read_only_roles"]:
        for matrix_grants in (grants, deploy_grants):
            for tbl, ops in matrix_grants.get(ro_role, {}).items():
                write_ops = [op for op in ops if op != "SELECT"]
                if write_ops:
                    raise RollbackEnvironmentMarkError(
                        "reader_write_violation",
                        f"read-only role {ro_role} granted {write_ops!r} on {tbl}",
                    )

    seen_artifacts: set[str] = set()
    for lease in ow["artifact_writer_leases"]:
        lease_id = lease.get("lease_id", "<unknown>")
        artifact = lease.get("artifact_path", "")
        if artifact in seen_artifacts:
            raise RollbackEnvironmentMarkError(
                "overlapping_artifact_scope", f"duplicate lease on {artifact}"
            )
        seen_artifacts.add(artifact)
        writers = lease.get("assigned_writers", [])
        if len(writers) != 1:
            raise RollbackEnvironmentMarkError(
                "competing_writer_refused", f"{lease_id} must have exactly one writer"
            )
        if lease.get("reviewer") == writers[0]:
            raise RollbackEnvironmentMarkError(
                "self_review_forbidden",
                f"{lease_id} reviewer equals writer {writers[0]!r}",
            )


def validate_st01_bundle(
    doc_text: str,
    st01_fixture: dict[str, Any],
    access_matrix: dict[str, Any],
    deploy_matrix: dict[str, Any],
) -> None:
    """Validate the ST01 rollback and environment-marker bundle end-to-end, failing closed."""
    _validate_baseline_guards(st01_fixture)
    _validate_rollback_and_env_contract(doc_text, st01_fixture)
    _validate_logging_and_auditref(st01_fixture)
    _validate_four_a_precedence(st01_fixture)
    _validate_one_writer_boundaries(st01_fixture, access_matrix, deploy_matrix)


# ---------------------------------------------------------------------------
# 1. Deliverables, pinned SHA-256 inputs, and repo hygiene
# ---------------------------------------------------------------------------


def test_st01_deliverables_pinned_inputs_and_repo_hygiene() -> None:
    assert RUNBOOK_PATH.is_file(), RUNBOOK_PATH
    assert PARENT_VERIFIER_PATH.is_file(), PARENT_VERIFIER_PATH
    assert PARENT_MARKERS_PATH.is_file(), PARENT_MARKERS_PATH
    assert PARENT_CLEAN_RECEIPT_PATH.is_file(), PARENT_CLEAN_RECEIPT_PATH
    assert PARENT_BLOCKED_RECEIPT_PATH.is_file(), PARENT_BLOCKED_RECEIPT_PATH
    assert ST01_FIXTURE_PATH.is_file(), ST01_FIXTURE_PATH
    assert ACCESS_MATRIX_PATH.is_file(), ACCESS_MATRIX_PATH
    assert DEPLOY_ACCESS_MATRIX_PATH.is_file(), DEPLOY_ACCESS_MATRIX_PATH
    assert LOG_SCHEMA_PATH.is_file(), LOG_SCHEMA_PATH

    assert not (ROOT / "db").exists()
    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()
    assert not (ST01_FIXTURE_PATH.parent / "__init__.py").exists()

    assert ST01_FIXTURE["work_item"] == "UAD-E19-WP10-T01-ST01"
    assert ST01_FIXTURE["issue_number"] == 1440
    assert ST01_FIXTURE["parent_work_item"] == "UAD-E19-WP10-T01"
    assert ST01_FIXTURE["parent_issue_number"] == 1419
    assert ST01_FIXTURE["deliverables"] == ["docs/runbooks/deploy.md"]
    assert ST01_FIXTURE["synthetic_only"] is True
    assert ST01_FIXTURE["contains_real_pii_or_serials"] is False
    assert ST01_FIXTURE["operational_approval_granted"] is False
    assert ST01_FIXTURE["implicit_approval_allowed"] is False

    for pin in ST01_FIXTURE["pinned_inputs"]:
        target = (ROOT / pin["path"]).resolve()
        assert target.is_file(), pin["path"]
        assert str(target).startswith(str(ROOT)), pin["path"]
        actual = "sha256:" + hashlib.sha256(target.read_bytes()).hexdigest()
        assert actual == pin["sha256"], (pin["path"], actual, pin["sha256"])

    self_text = Path(__file__).read_text(encoding="utf-8")
    for label, text in (
        ("deploy.md", RUNBOOK_TEXT),
        ("verify_rollback_environment_mark.json", ST01_FIXTURE_TEXT),
        ("test_e19_wp10_st01_verify_rollback_environment_mark.py", self_text),
    ):
        assert LOCAL_HOME_PATH_RE.search(text) is None, label
        for rx, secret_kind in SECRET_PATTERNS:
            assert rx.search(text) is None, (label, secret_kind)


# ---------------------------------------------------------------------------
# 2. Parent T01 verifier parity & ST01 positive controls
# ---------------------------------------------------------------------------


def test_parent_t01_verifier_and_st01_positive_bundle_pass() -> None:
    assert PARENT.verify_runbook_parity(ROOT) == []
    report = PARENT.verify_all(ROOT)
    assert report["valid"] is True, report

    markers_payload = json.loads(PARENT_MARKERS_PATH.read_text(encoding="utf-8"))
    dry_run_res = PARENT.dry_run_environment_markers(markers_payload)
    assert dry_run_res["valid"] is True, dry_run_res["findings"]
    assert dry_run_res["all_resolved_to_scratch"] is True
    assert dry_run_res["production_targeted"] is False

    validate_st01_bundle(
        RUNBOOK_TEXT,
        copy.deepcopy(ST01_FIXTURE),
        copy.deepcopy(ACCESS_MATRIX),
        copy.deepcopy(DEPLOY_ACCESS_MATRIX),
    )


def test_log_schema_regex_and_enum_alignment() -> None:
    policy = ST01_FIXTURE["bounded_cardinality_and_logging_policy"]
    assert policy["audit_ref_regex"] == LOG_SCHEMA["properties"]["audit_ref"]["pattern"]
    assert policy["single_line_message_regex"] == LOG_SCHEMA["properties"]["message"]["pattern"]
    assert policy["allowed_label_enums"]["component"] == LOG_SCHEMA["properties"]["component"]["enum"]
    assert policy["allowed_label_enums"]["outcome"] == LOG_SCHEMA["properties"]["outcome"]["enum"]
    assert policy["allowed_label_enums"]["error_code"] == LOG_SCHEMA["properties"]["error_code"]["enum"]
    assert policy["allowed_label_enums"]["stage"] == LOG_SCHEMA["$defs"]["bounded_context"]["properties"]["stage"]["enum"]
    assert policy["allowed_label_enums"]["environment"] == LOG_SCHEMA["$defs"]["bounded_context"]["properties"]["environment"]["enum"]
    assert policy["allowed_label_enums"]["source_namespace"] == LOG_SCHEMA["$defs"]["bounded_context"]["properties"]["source_namespace"]["enum"]


@pytest.mark.parametrize(
    "anchor",
    ST01_FIXTURE["rollback_and_environment_contract"]["pre_promotion_rollback_anchors"],
    ids=[
        a["anchor_id"]
        for a in ST01_FIXTURE["rollback_and_environment_contract"]["pre_promotion_rollback_anchors"]
    ],
)
def test_st01_pre_promotion_rollback_anchors_pass_parent_evaluator(
    anchor: dict[str, Any],
) -> None:
    """Bind each ST01 rollback anchor into clean receipt and verify pre-promotion evaluation."""
    clean = json.loads(PARENT_CLEAN_RECEIPT_PATH.read_text(encoding="utf-8"))
    clean["rollback_anchor"] = copy.deepcopy(anchor)
    res = PARENT.evaluate_staged_rollout(clean, repo_root=ROOT)
    assert res["promoted"] is True, res
    assert res["recovery_choice"] == anchor["migration_recovery_choice"]
    assert res["last_compatible_image"] == anchor["last_compatible_image"]
    assert res["last_compatible_migration"] == anchor["last_compatible_migration"]


@pytest.mark.parametrize(
    "marker_case",
    ST01_FIXTURE["rollback_and_environment_contract"]["environment_marker_cases"],
    ids=[
        c["case_id"]
        for c in ST01_FIXTURE["rollback_and_environment_contract"]["environment_marker_cases"]
    ],
)
def test_st01_environment_marker_dry_run_cases_resolve_to_scratch(
    marker_case: dict[str, Any],
) -> None:
    res = PARENT.dry_run_environment_markers(marker_case)
    assert res["valid"] is True, res["findings"]
    assert res["all_resolved_to_scratch"] is True
    assert res["production_targeted"] is False
    assert len(res["checked_selectors"]) == len(PARENT.REQUIRED_SELECTOR_NAMES)


@pytest.mark.parametrize(
    "case",
    ST01_FIXTURE["positive_controls"],
    ids=[c["case_id"] for c in ST01_FIXTURE["positive_controls"]],
)
def test_st01_positive_controls_pass(case: dict[str, Any]) -> None:
    assert case["case_id"]
    validate_st01_bundle(
        RUNBOOK_TEXT,
        copy.deepcopy(ST01_FIXTURE),
        copy.deepcopy(ACCESS_MATRIX),
        copy.deepcopy(DEPLOY_ACCESS_MATRIX),
    )


# ---------------------------------------------------------------------------
# 3. Fail-closed negative controls (NC-01..NC-28)
# ---------------------------------------------------------------------------


def _apply_negative_mutation(
    doc_text: str,
    st01_fixture: dict[str, Any],
    access_matrix: dict[str, Any],
    deploy_matrix: dict[str, Any],
    mutation: dict[str, Any],
) -> tuple[str, dict[str, Any], dict[str, Any], dict[str, Any]]:
    target = mutation["target"]
    if target == "top_level_field":
        st01_fixture.update(mutation["patch"])
    elif target == "rollback_anchor":
        aid = mutation["anchor_id"]
        for anchor in st01_fixture["rollback_and_environment_contract"][
            "pre_promotion_rollback_anchors"
        ]:
            if anchor["anchor_id"] == aid:
                anchor.update(mutation["patch"])
    elif target == "env_selector":
        cid = mutation["case_id"]
        sel = mutation["selector"]
        for case in st01_fixture["rollback_and_environment_contract"]["environment_marker_cases"]:
            if case["case_id"] == cid:
                for entry in case["selectors"]:
                    if entry["selector"] == sel:
                        entry.update(mutation["patch"])
    elif target == "event_labels":
        evt_id = mutation["event_id"]
        for evt in st01_fixture["bounded_cardinality_and_logging_policy"][
            "positive_inspection_events"
        ]:
            if evt["event_id"] == evt_id:
                if "add_label" in mutation:
                    evt["labels"].update(mutation["add_label"])
                if "patch_labels" in mutation:
                    evt["labels"].update(mutation["patch_labels"])
    elif target == "event_message":
        evt_id = mutation["event_id"]
        for evt in st01_fixture["bounded_cardinality_and_logging_policy"][
            "positive_inspection_events"
        ]:
            if evt["event_id"] == evt_id:
                evt["message"] = mutation["message"]
    elif target == "event_field":
        evt_id = mutation["event_id"]
        for evt in st01_fixture["bounded_cardinality_and_logging_policy"][
            "positive_inspection_events"
        ]:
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
        deploy_matrix["grants"][role][table] = list(mutation["operations"])
    elif target == "artifact_lease":
        lease_id = mutation["lease_id"]
        for lease in st01_fixture["one_writer_boundaries"]["artifact_writer_leases"]:
            if lease["lease_id"] == lease_id:
                lease.update(mutation["patch"])
    else:
        raise AssertionError(f"Unsupported mutation target: {target}")
    return doc_text, st01_fixture, access_matrix, deploy_matrix


@pytest.mark.parametrize(
    "control",
    ST01_FIXTURE["negative_controls"],
    ids=[c["case_id"] for c in ST01_FIXTURE["negative_controls"]],
)
def test_st01_negative_controls_fail_closed(control: dict[str, Any]) -> None:
    doc_text, st01_fix, matrix, deploy_matrix = _apply_negative_mutation(
        RUNBOOK_TEXT,
        copy.deepcopy(ST01_FIXTURE),
        copy.deepcopy(ACCESS_MATRIX),
        copy.deepcopy(DEPLOY_ACCESS_MATRIX),
        control["mutation"],
    )
    with pytest.raises(RollbackEnvironmentMarkError) as exc_info:
        validate_st01_bundle(doc_text, st01_fix, matrix, deploy_matrix)
    assert exc_info.value.code == control["expected_error_code"], (
        control["case_id"],
        exc_info.value.code,
        exc_info.value.detail,
    )
