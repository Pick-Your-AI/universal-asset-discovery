"""Offline stdlib-only ST01 contract tests for UAD-E19-WP07-T01-ST01 (#1437).

Verifies passive opt-in distinction in ``docs/collectors/development.md`` and
``tests/fixtures/collectors/e19-wp07/adapter-fixture-tutorial.json`` against
``tests/fixtures/architecture/e19-wp07-st01/verify_passive_opt_distinction.json``
and the parent T01 verifier (``tests/contracts/e19_wp07_adapter_fixture_tutorial.py``):

  - Passive install discovery only: neither ``installation_id`` nor
    ``source_available=true`` authorizes launching compute workloads; workload
    commands fail closed with ``DENY_COMPUTE`` / ``refuse_command``.
  - Opt-out consent states (``off``, ``pending``, ``revoked``, ``expired``)
    fail closed before any source read (``source_reads == 0``,
    ``workload_launches == 0``, ``subprocess_calls == 0``).
  - Separate links to the resource-limit consent design
    (``docs/security/consent.md``, ``docs/planning/e03/limits.md``,
    ``docs/planning/e05/workload-consent.md``,
    ``docs/planning/e05/resource-controls.md``) resolve inside the repo root
    and align with ``consent-separation-table``.
  - Three-collection isolation: unit-specific records stay inside ``user_data``
    with ``catalog_id=None``, ``match_confidence=None``, and ``unverified=True``.
  - Bounded-cardinality labels (closed enum sets aligned with
    ``ops/observability/log-schema.json``; zero unit/tenant/install keys) and
    single-line scrubbed messages (<=256 chars, no newlines/UUIDs/markers).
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

if str(ROOT / "packages") not in sys.path:
    sys.path.insert(0, str(ROOT / "packages"))

from uad_resource_controls.resource_controls import (  # noqa: E402
    ResourceBudget,
    ResourceController,
)

DOC_PATH = ROOT / "docs" / "collectors" / "development.md"
PARENT_FIXTURE_PATH = (
    ROOT / "tests" / "fixtures" / "collectors" / "e19-wp07" / "adapter-fixture-tutorial.json"
)
PARENT_VERIFIER_PATH = ROOT / "tests" / "contracts" / "e19_wp07_adapter_fixture_tutorial.py"
ST01_FIXTURE_PATH = (
    ROOT
    / "tests"
    / "fixtures"
    / "architecture"
    / "e19-wp07-st01"
    / "verify_passive_opt_distinction.json"
)
ACCESS_MATRIX_PATH = ROOT / "database" / "architecture" / "storage" / "access_matrix.json"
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
    mod_name = "uad_e19_wp07_st01_parent_verifier"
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


class PassiveOptDistinctionError(ValueError):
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
    """Validate the ST01 passive opt-in distinction bundle end-to-end, failing closed."""
    # 1. Synthetic-only and passive-only baseline guards
    if (
        st01_fixture.get("synthetic_only") is not True
        or st01_fixture.get("contains_real_pii_or_serials") is not False
        or st01_fixture.get("operational_approval_granted") is not False
        or st01_fixture.get("passive_discovery_only") is not True
        or st01_fixture.get("compute_execution_controls_present") is not False
    ):
        raise PassiveOptDistinctionError(
            "non_synthetic_or_approval_violation",
            "ST01 fixture must remain synthetic-only, passive-only, and unapproved for prod",
        )

    # 2. Parent doc parity and separate resource-limit consent design links
    doc_errors = PARENT.verify_doc_parity(doc_text, parent_fixture)
    if doc_errors:
        first = doc_errors[0]
        code = first.split(":", 1)[0]
        raise PassiveOptDistinctionError(code, first)

    contract = st01_fixture["passive_opt_distinction_contract"]
    if tuple(contract.get("three_collections", ())) != REQUIRED_COLLECTIONS:
        raise PassiveOptDistinctionError(
            "three_collections_mismatch",
            f"unexpected collections {contract.get('three_collections')!r}",
        )

    for link_spec in contract.get("required_consent_design_links", []):
        target = link_spec.get("link_target", "")
        repo_path = link_spec.get("repo_path", "")
        if not target or target not in doc_text:
            raise PassiveOptDistinctionError(
                "missing_consent_design_link",
                f"missing link {target!r} in development.md",
            )
        resolved = (DOC_PATH.parent / target).resolve()
        if not resolved.is_file() or not str(resolved).startswith(str(ROOT)):
            raise PassiveOptDistinctionError(
                "broken_consent_design_link",
                f"link {target!r} does not resolve inside repo root",
            )
        if resolved != (ROOT / repo_path).resolve():
            raise PassiveOptDistinctionError(
                "consent_link_target_mismatch",
                f"link {target!r} resolved to {resolved} != {repo_path}",
            )

    # 3. Opt-out and passive-install-only distinction rules
    for opt_case in contract.get("opt_out_cases", []):
        cid = opt_case.get("case_id", "<unknown>")
        if opt_case.get("passive_discovery") == "active":
            raise PassiveOptDistinctionError(
                "invalid_opt_out_state",
                f"{cid} passive_discovery cannot be active in opt_out_cases",
            )
        if opt_case.get("expected_source_reads") != 0:
            raise PassiveOptDistinctionError(
                "opt_out_source_read_forbidden",
                f"{cid} expected_source_reads must be 0",
            )
        if opt_case.get("expected_workload_launches") != 0:
            raise PassiveOptDistinctionError(
                "workload_launch_forbidden",
                f"{cid} expected_workload_launches must be 0",
            )
        if opt_case.get("expected_subprocess_calls") != 0:
            raise PassiveOptDistinctionError(
                "subprocess_launch_forbidden",
                f"{cid} expected_subprocess_calls must be 0",
            )
        if opt_case.get("expected_compute_policy") != "DENY_COMPUTE":
            raise PassiveOptDistinctionError(
                "compute_policy_must_deny",
                f"{cid} expected_compute_policy must be DENY_COMPUTE",
            )
        if opt_case.get("expected_workload_decision") != "refuse_command":
            raise PassiveOptDistinctionError(
                "workload_command_must_be_refused",
                f"{cid} expected_workload_decision must be refuse_command",
            )

    for install_case in contract.get("passive_install_only_cases", []):
        cid = install_case.get("case_id", "<unknown>")
        if install_case.get("expected_compute_policy") != "DENY_COMPUTE":
            raise PassiveOptDistinctionError(
                "install_id_cannot_authorize_compute",
                f"{cid} installation_id/source_available cannot authorize compute",
            )
        if install_case.get("expected_workload_launches") != 0:
            raise PassiveOptDistinctionError(
                "workload_launch_forbidden",
                f"{cid} expected_workload_launches must be 0",
            )
        if install_case.get("expected_subprocess_calls") != 0:
            raise PassiveOptDistinctionError(
                "subprocess_launch_forbidden",
                f"{cid} expected_subprocess_calls must be 0",
            )
        if install_case.get("expected_workload_decision") != "refuse_command":
            raise PassiveOptDistinctionError(
                "workload_command_must_be_refused",
                f"{cid} expected_workload_decision must be refuse_command",
            )
        if install_case.get("expected_target_collection") != "user_data":
            raise PassiveOptDistinctionError(
                "unit_record_outside_user_data",
                f"{cid} unit observation must remain in user_data",
            )
        if (
            install_case.get("expected_catalog_id") is not None
            or install_case.get("expected_match_confidence") is not None
            or install_case.get("expected_unverified") is not True
        ):
            raise PassiveOptDistinctionError(
                "unverified_lineage_violated",
                f"{cid} must preserve catalog_id=None, match_confidence=None, unverified=True",
            )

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
                raise PassiveOptDistinctionError(
                    "unbounded_label_cardinality",
                    f"{evt_id} uses forbidden/unbounded label key {key!r}",
                )
            if key in allowed_enums and val not in allowed_enums[key]:
                raise PassiveOptDistinctionError(
                    "undeclared_label_value",
                    f"{evt_id} label {key}={val!r} outside bounded enum",
                )
        if set(labels.keys()) != allowed_label_keys:
            raise PassiveOptDistinctionError(
                "unbounded_label_cardinality",
                f"{evt_id} label key set mismatch",
            )

        msg = evt.get("message", "")
        if not line_re.fullmatch(msg):
            raise PassiveOptDistinctionError(
                "multiline_or_unscrubbed_message",
                f"{evt_id} message violates single-line scrubbed regex",
            )
        if UUID_RE.search(msg) or LOCAL_HOME_PATH_RE.search(msg):
            raise PassiveOptDistinctionError(
                "multiline_or_unscrubbed_message",
                f"{evt_id} message leaks raw UUID or local path",
            )
        for marker in forbidden_markers:
            if marker in msg:
                raise PassiveOptDistinctionError(
                    "multiline_or_unscrubbed_message",
                    f"{evt_id} message leaks forbidden marker {marker!r}",
                )
        for rx, secret_label in SECRET_PATTERNS:
            if rx.search(msg):
                raise PassiveOptDistinctionError(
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
                raise PassiveOptDistinctionError(
                    "invalid_audit_ref",
                    f"{evt_id} invalid audit_ref {audit_ref!r}",
                )
            if boundary != "user_data_ref_only":
                raise PassiveOptDistinctionError(
                    "collection_boundary_mismatch",
                    f"{evt_id} collection_boundary {boundary!r} != 'user_data_ref_only'",
                )

    # 5. 4A retention tombstone & legal-hold precedence
    four_a = st01_fixture["four_a_retention_tombstone_precedence"]
    if four_a.get("backup_schedule_mode") != "single_platform_schedule":
        raise PassiveOptDistinctionError(
            "per_tenant_backup_schedule_forbidden",
            "4A requires single_platform_schedule",
        )
    if four_a.get("per_tenant_backup_schedules_allowed") is not False:
        raise PassiveOptDistinctionError(
            "per_tenant_backup_schedule_forbidden",
            "per_tenant_backup_schedules_allowed must be False",
        )
    if four_a.get("tombstone_storage_schema") != "user_data":
        raise PassiveOptDistinctionError(
            "tombstone_schema_violation",
            "tombstones must remain in user_data",
        )
    if tuple(four_a.get("covered_schemas", ())) != REQUIRED_COLLECTIONS:
        raise PassiveOptDistinctionError(
            "three_collections_mismatch",
            "4A backup coverage must match three collections",
        )

    for rec in four_a.get("reconciliation_records", []):
        computed = _reconcile_4a_record(rec)
        expected = rec.get("expected_disposition")
        if computed != expected:
            if rec.get("active_legal_hold") is True and expected != "held":
                raise PassiveOptDistinctionError(
                    "legal_hold_precedence_violated",
                    f"{rec.get('record_id')} legal hold overridden by {expected!r}",
                )
            if rec.get("tombstoned") is True and expected == "kept":
                raise PassiveOptDistinctionError(
                    "tombstone_resurrection_forbidden",
                    f"{rec.get('record_id')} tombstoned record resurrected as kept",
                )
            raise PassiveOptDistinctionError(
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
            raise PassiveOptDistinctionError(
                "competing_writer_refused",
                f"{schema_name} must have exactly one writer, got {writers!r}",
            )
        writer_role = writers[0]
        if writer_role != expected_schema_writer.get(schema_name):
            raise PassiveOptDistinctionError(
                "catalog_writer_boundary_violation",
                f"{schema_name} writer {writer_role!r} violates one-writer schema boundary",
            )
        role_grants = grants.get(writer_role, {})
        for tbl in writer_spec.get("allowed_tables", []):
            if tbl not in role_grants:
                raise PassiveOptDistinctionError(
                    "missing_writer_grant",
                    f"{writer_role} missing grant on {tbl}",
                )
        for granted_tbl in role_grants:
            if not granted_tbl.startswith(f"{schema_name}."):
                raise PassiveOptDistinctionError(
                    "cross_schema_writer_violation",
                    f"{writer_role} granted write outside {schema_name}: {granted_tbl}",
                )

    for ro_role in ow["read_only_roles"]:
        for tbl, ops in grants.get(ro_role, {}).items():
            write_ops = [op for op in ops if op != "SELECT"]
            if write_ops:
                raise PassiveOptDistinctionError(
                    "reader_write_violation",
                    f"read-only role {ro_role} granted {write_ops!r} on {tbl}",
                )

    seen_artifacts: set[str] = set()
    for lease in ow["artifact_writer_leases"]:
        lease_id = lease.get("lease_id", "<unknown>")
        artifact = lease.get("artifact_path", "")
        if artifact in seen_artifacts:
            raise PassiveOptDistinctionError(
                "overlapping_artifact_scope",
                f"duplicate lease on {artifact}",
            )
        seen_artifacts.add(artifact)
        writers = lease.get("assigned_writers", [])
        if len(writers) != 1:
            raise PassiveOptDistinctionError(
                "competing_writer_refused",
                f"{lease_id} must have exactly one writer",
            )
        if lease.get("reviewer") == writers[0]:
            raise PassiveOptDistinctionError(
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

    assert ST01_FIXTURE["work_item"] == "UAD-E19-WP07-T01-ST01"
    assert ST01_FIXTURE["issue_number"] == 1437
    assert ST01_FIXTURE["parent_work_item"] == "UAD-E19-WP07-T01"
    assert ST01_FIXTURE["parent_issue_number"] == 1416
    assert ST01_FIXTURE["deliverables"] == ["docs/collectors/development.md"]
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
        ("development.md", DOC_TEXT),
        ("verify_passive_opt_distinction.json", ST01_FIXTURE_TEXT),
        ("test_e19_wp07_st01_verify_passive_opt_distinction.py", self_text),
    ):
        assert LOCAL_HOME_PATH_RE.search(text) is None, label
        for rx, secret_kind in SECRET_PATTERNS:
            assert rx.search(text) is None, (label, secret_kind)


# ---------------------------------------------------------------------------
# 2. Parent T01 verifier parity & ST01 positive controls
# ---------------------------------------------------------------------------


def test_parent_t01_verifier_and_st01_positive_bundle_pass(tmp_path: Path) -> None:
    assert PARENT.verify_pinned_inputs(ROOT, PARENT_FIXTURE) == []
    assert PARENT.verify_doc_parity(DOC_TEXT, PARENT_FIXTURE) == []

    mod, fix_copy = PARENT.load_tutorial_module_in_workspace(
        DOC_TEXT,
        PARENT_FIXTURE,
        tmp_path / "st01_parent_parity",
        module_name="e19_wp07_st01_parent_parity",
    )
    fixture_loaded = json.loads(fix_copy.read_text(encoding="utf-8"))
    report = mod.run_tutorial_fixture(fixture_loaded)
    assert PARENT.validate_report_against_repo_contracts(report, PARENT_FIXTURE) == []

    validate_st01_bundle(
        DOC_TEXT,
        copy.deepcopy(PARENT_FIXTURE),
        copy.deepcopy(ST01_FIXTURE),
        copy.deepcopy(ACCESS_MATRIX),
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
    "opt_case",
    ST01_FIXTURE["passive_opt_distinction_contract"]["opt_out_cases"],
    ids=[c["case_id"] for c in ST01_FIXTURE["passive_opt_distinction_contract"]["opt_out_cases"]],
)
def test_st01_opt_out_cases_execute_zero_source_reads_and_zero_launches(
    tmp_path: Path, opt_case: dict[str, Any]
) -> None:
    """Run extracted tutorial probe with opt-out and verify zero source reads/launches."""
    mod, _ = PARENT.load_tutorial_module_in_workspace(
        DOC_TEXT,
        PARENT_FIXTURE,
        tmp_path / f"opt_{opt_case['case_id']}",
        module_name=f"e19_wp07_st01_opt_{opt_case['case_id']}",
    )
    base_case = copy.deepcopy(
        next(c for c in PARENT_FIXTURE["cases"] if c["case_id"] == "tut-06-opt-out-no-read")
    )
    base_case["consent"]["passive_discovery"] = opt_case["passive_discovery"]
    base_case["consent"]["compute_participation"] = opt_case["compute_participation"]
    base_case["probe_behavior"]["source_available"] = opt_case["source_available"]

    probe = mod.InProcessSyntheticProbe(defaults=PARENT_FIXTURE["defaults"])
    with mod.ForbiddenLaunchSentinel() as sentinel:
        res = probe.probe_and_collect(base_case)

    assert probe.source_reads == opt_case["expected_source_reads"] == 0
    assert res["source_reads"] == 0
    assert res["workload_launches"] == opt_case["expected_workload_launches"] == 0
    assert sentinel.blocked_calls == opt_case["expected_subprocess_calls"] == 0
    assert res["disposition"] == opt_case["expected_disposition"]
    assert res["collect_status"] == opt_case["expected_collect_status"]
    assert res["record_count"] == 0
    assert res["envelopes"] == []
    assert res["compute_policy"] == opt_case["expected_compute_policy"]
    assert res["workload_decision"] == opt_case["expected_workload_decision"]


@pytest.mark.parametrize(
    "install_case",
    ST01_FIXTURE["passive_opt_distinction_contract"]["passive_install_only_cases"],
    ids=[
        c["case_id"]
        for c in ST01_FIXTURE["passive_opt_distinction_contract"]["passive_install_only_cases"]
    ],
)
def test_st01_installation_id_and_source_available_refuse_workload_execution(
    tmp_path: Path, install_case: dict[str, Any]
) -> None:
    """Verify installation_id + source_available record passive inventory only and refuse commands."""
    mod, _ = PARENT.load_tutorial_module_in_workspace(
        DOC_TEXT,
        PARENT_FIXTURE,
        tmp_path / f"install_{install_case['case_id']}",
        module_name=f"e19_wp07_st01_inst_{install_case['case_id']}",
    )
    base_case = copy.deepcopy(
        next(
            c
            for c in PARENT_FIXTURE["cases"]
            if c["case_id"] == "tut-07-install-id-available-still-deny-workload"
        )
    )
    base_case["consent"]["passive_discovery"] = install_case["passive_discovery"]
    base_case["consent"]["compute_participation"] = install_case["compute_participation"]
    base_case["probe_behavior"]["source_available"] = install_case["source_available"]
    base_case["source_payload"]["installation_id"] = install_case["installation_id"]
    base_case["workload_attempt"] = copy.deepcopy(install_case["workload_command"])

    probe = mod.InProcessSyntheticProbe(defaults=PARENT_FIXTURE["defaults"])
    with mod.ForbiddenLaunchSentinel() as sentinel:
        res = probe.probe_and_collect(base_case)

    assert res["collect_status"] == install_case["expected_collect_status"]
    assert res["record_count"] == install_case["expected_record_count"]
    assert res["source_reads"] == install_case["expected_source_reads"]
    assert res["workload_launches"] == install_case["expected_workload_launches"] == 0
    assert sentinel.blocked_calls == install_case["expected_subprocess_calls"] == 0
    assert res["compute_policy"] == install_case["expected_compute_policy"] == "DENY_COMPUTE"
    assert res["workload_decision"] == install_case["expected_workload_decision"] == "refuse_command"

    env = res["envelopes"][0]
    assert env["normalized_value"]["target_collection"] == install_case["expected_target_collection"]
    assert env["normalized_value"]["installation_id"] == install_case["installation_id"]
    assert env["normalized_value"]["logical_cpus"]["unverified"] is install_case["expected_unverified"]
    assert env["catalog_id"] is install_case["expected_catalog_id"]
    assert env["match_confidence"] is install_case["expected_match_confidence"]

    # Cross-check against ResourceController (packages/uad_resource_controls)
    rc = ResourceController(budget=ResourceBudget())
    called = 0

    def _never_run() -> None:
        nonlocal called
        called += 1

    outcome = rc.run_adapter("synthetic-passive-adapter", _never_run, kind="workload")
    assert outcome.kind == "refused_workload"
    assert called == 0

    # Cross-check against FAH resource controls with installation_id and off consent
    fah_decision = PARENT.FAH_LIMITS.evaluate_policy(
        ceilings={},
        consent={"state": "off", "expires_at": None},
        request=install_case["workload_command"],
        now=PARENT_FIXTURE["defaults"]["ingested_at"],
    )
    assert fah_decision.decision == PARENT.FAH_LIMITS.REFUSE_COMMAND
    assert fah_decision.command_accepted is False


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
    if target == "opt_out_case":
        cid = mutation["case_id"]
        for row in st01_fixture["passive_opt_distinction_contract"]["opt_out_cases"]:
            if row["case_id"] == cid:
                row.update(mutation["patch"])
    elif target == "passive_install_case":
        cid = mutation["case_id"]
        for row in st01_fixture["passive_opt_distinction_contract"]["passive_install_only_cases"]:
            if row["case_id"] == cid:
                row.update(mutation["patch"])
    elif target == "strip_doc_text":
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
    with pytest.raises(PassiveOptDistinctionError) as exc_info:
        validate_st01_bundle(doc_text, parent_fix, st01_fix, matrix)
    assert exc_info.value.code == control["expected_error_code"], (
        control["case_id"],
        exc_info.value.code,
        exc_info.value.detail,
    )
