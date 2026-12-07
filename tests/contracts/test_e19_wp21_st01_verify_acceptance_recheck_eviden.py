"""Offline stdlib-only ST01 contract tests for UAD-E19-WP21-T01-ST01 (#1484).

Verifies acceptance and evidence recheck rules in ``docs/agents/handoff.md``
and ``tests/fixtures/agents/e19-wp21-handoff.json`` against
``tests/fixtures/agents/e19-wp21-st01/verify_acceptance_recheck_eviden.json``
and the parent T01 verifier
(``tests/contracts/e19_wp21_define_custody_evidence_receipt.py``):

  - Receipt manifest validation runs fail-closed before changing writer
    assignment (``manifest_validated_before_transfer == True``).
  - Native and synthetic ``result_origin`` labels stay explicitly separated;
    synthetic receipts claiming unverified ``native`` execution or unrecorded /
    promoted skips fail closed as ``unsupported_status_promotion``.
  - Artifact digest mismatch, tampered ``manifest_sha256``, and revision
    mismatch preserve the existing writer and mark handoff ``unresolved``.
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
  - Fail-closed negative controls (``NC-01``..``NC-23``).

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

DOC_PATH = ROOT / "docs" / "agents" / "handoff.md"
PARENT_FIXTURE_PATH = ROOT / "tests" / "fixtures" / "agents" / "e19-wp21-handoff.json"
PARENT_VERIFIER_PATH = ROOT / "tests" / "contracts" / "e19_wp21_define_custody_evidence_receipt.py"
PARENT_TEST_PATH = ROOT / "tests" / "contracts" / "test_e19_wp21_define_custody_evidence_receipt.py"
ST01_FIXTURE_PATH = (
    ROOT
    / "tests"
    / "fixtures"
    / "agents"
    / "e19-wp21-st01"
    / "verify_acceptance_recheck_eviden.json"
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


VERIFIER = _load_module("uad_e19_wp21_st01_parent_verifier", PARENT_VERIFIER_PATH)
PARENT_TESTS = _load_module("uad_e19_wp21_st01_parent_tests", PARENT_TEST_PATH)

DOC_TEXT = DOC_PATH.read_text(encoding="utf-8")
PARENT_FIXTURE_TEXT = PARENT_FIXTURE_PATH.read_text(encoding="utf-8")
PARENT_FIXTURE = json.loads(PARENT_FIXTURE_TEXT)
ST01_FIXTURE_TEXT = ST01_FIXTURE_PATH.read_text(encoding="utf-8")
ST01_FIXTURE = json.loads(ST01_FIXTURE_TEXT)
LOG_SCHEMA = json.loads(LOG_SCHEMA_PATH.read_text(encoding="utf-8"))
ACCESS_MATRIX = json.loads(ACCESS_MATRIX_PATH.read_text(encoding="utf-8"))
OBS_SCHEMA = json.loads(OBS_SCHEMA_PATH.read_text(encoding="utf-8"))
DUAL_SOURCE = json.loads(DUAL_SOURCE_PATH.read_text(encoding="utf-8"))


class AcceptanceRecheckValidationError(AssertionError):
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


def _replay_acceptance_case(
    parent_fixture: dict[str, Any],
    case: dict[str, Any],
) -> tuple[list[str], dict[str, Any]]:
    """Replay a single ST01 receipt parser and reconciliation case."""
    spec = copy.deepcopy(parent_fixture["receipt_spec"])
    receipt = copy.deepcopy(case["receipt"])
    expectation = copy.deepcopy(case["receiver_expectation"])
    active_leases = copy.deepcopy(case.get("active_leases"))

    validation_errors = VERIFIER.validate_receipt_manifest(receipt, spec)
    outcome = VERIFIER.reconcile_handoff(
        receipt,
        expectation,
        active_leases=active_leases,
        spec=spec,
    )
    return validation_errors, outcome


def _validate_acceptance_recheck_contract(
    doc_text: str,
    parent_fixture: dict[str, Any],
    st01_fixture: dict[str, Any],
) -> None:
    """Validate ST01 doc headings, parent parity, and receipt replay expectations."""
    contract = st01_fixture["acceptance_recheck_contract"]
    for heading in contract["required_doc_headings"]:
        if heading not in doc_text:
            raise AcceptanceRecheckValidationError(
                "missing_handoff_doc_section",
                f"docs/agents/handoff.md lacks heading {heading!r}",
            )

    doc_errors = VERIFIER.verify_doc_parity(doc_text, parent_fixture)
    if doc_errors:
        raise AcceptanceRecheckValidationError("doc_parity_mismatch", "; ".join(doc_errors))

    parent_scenario_ids = [sc["scenario_id"] for sc in parent_fixture["tabletop_scenarios"]]
    if contract["parent_scenario_ids"] != parent_scenario_ids:
        raise AcceptanceRecheckValidationError(
            "parent_scenarios_mismatch",
            f"{contract['parent_scenario_ids']!r} != {parent_scenario_ids!r}",
        )

    for case in contract["receipt_parser_replay_cases"]:
        case_id = case["case_id"]
        validation_errors, outcome = _replay_acceptance_case(parent_fixture, case)

        expected_val_errors = case["expected_validation_errors"]
        if validation_errors != expected_val_errors:
            raise AcceptanceRecheckValidationError(
                "receipt_validation_mismatch",
                f"{case_id}: validation_errors {validation_errors!r} != {expected_val_errors!r}",
            )

        expected = case["expected_outcome"]
        for field_name in (
            "disposition",
            "reason",
            "writer_before",
            "writer_after",
            "writer_changed",
            "handoff_state",
            "status_after",
            "manifest_validated_before_transfer",
        ):
            if outcome[field_name] != expected[field_name]:
                raise AcceptanceRecheckValidationError(
                    "acceptance_recheck_outcome_mismatch",
                    f"{case_id}: {field_name} {outcome[field_name]!r} != {expected[field_name]!r}",
                )


def _validate_three_collections_and_passive_boundary(st01_fixture: dict[str, Any]) -> None:
    """Validate user_data vs catalog boundaries and passive-only constraints."""
    tc = st01_fixture["three_collections_and_passive_boundary"]
    if tuple(tc.get("required_collections", ())) != REQUIRED_COLLECTIONS:
        raise AcceptanceRecheckValidationError(
            "three_collections_mismatch",
            f"unexpected collections {tc.get('required_collections')!r}",
        )
    if tc.get("passive_discovery_only") is not True or tc.get("compute_opt_in_default") is not False:
        raise AcceptanceRecheckValidationError(
            "compute_opt_in_required",
            "passive_discovery_only must be True and compute_opt_in_default must be False",
        )

    sample = tc["sample_observation"]
    if not (set(OBS_SCHEMA["required"]) <= set(sample.keys())):
        raise AcceptanceRecheckValidationError(
            "observation_schema_mismatch",
            "sample_observation missing required v1 schema fields",
        )
    if sample.get("catalog_id") is not None or sample.get("match_confidence") is not None:
        raise AcceptanceRecheckValidationError(
            "unverified_field_fabricated",
            "unmatched sample_observation must keep catalog_id and match_confidence null",
        )

    ok = VERIFIER.validate_collection_and_compute_boundary("user_data", sample, compute_opt_in=False)
    if ok != {"disposition": "accepted", "reason": "ok", "target_collection": "user_data"}:
        raise AcceptanceRecheckValidationError(
            "three_collections_mismatch",
            f"user_data passive boundary check failed: {ok!r}",
        )

    for catalog in ("hardware_catalog", "software_catalog"):
        leak = VERIFIER.validate_collection_and_compute_boundary(catalog, sample, compute_opt_in=False)
        if leak.get("disposition") != "refused" or leak.get("reason") != "catalog_unit_leak_refused":
            raise AcceptanceRecheckValidationError(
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
                raise AcceptanceRecheckValidationError(
                    "unbounded_label_cardinality",
                    f"{evt_id} uses forbidden/unbounded label key {key!r}",
                )
            if key in allowed_enums and val not in allowed_enums[key]:
                raise AcceptanceRecheckValidationError(
                    "undeclared_label_value",
                    f"{evt_id} label {key}={val!r} outside bounded enum",
                )
        if set(labels.keys()) != allowed_label_keys:
            raise AcceptanceRecheckValidationError(
                "unbounded_label_cardinality",
                f"{evt_id} label key set mismatch",
            )

        msg = evt.get("message", "")
        if not line_re.fullmatch(msg):
            raise AcceptanceRecheckValidationError(
                "multiline_or_unscrubbed_message",
                f"{evt_id} message violates single-line scrubbed regex",
            )
        if UUID_RE.search(msg) or LOCAL_HOME_PATH_RE.search(msg):
            raise AcceptanceRecheckValidationError(
                "multiline_or_unscrubbed_message",
                f"{evt_id} message leaks raw UUID or local path",
            )
        for marker in forbidden_markers:
            if marker in msg:
                raise AcceptanceRecheckValidationError(
                    "multiline_or_unscrubbed_message",
                    f"{evt_id} message leaks forbidden marker {marker!r}",
                )
        for rx, secret_label in SECRET_PATTERNS:
            if rx.search(msg):
                raise AcceptanceRecheckValidationError(
                    "multiline_or_unscrubbed_message",
                    f"{evt_id} message leaks secret pattern {secret_label}",
                )

        audit_ref = evt.get("audit_ref")
        boundary = evt.get("collection_boundary")
        if not isinstance(audit_ref, str) or ".." in audit_ref or not audit_ref_re.fullmatch(audit_ref):
            raise AcceptanceRecheckValidationError(
                "invalid_audit_ref",
                f"{evt_id} invalid audit_ref {audit_ref!r}",
            )
        if boundary != "user_data_ref_only":
            raise AcceptanceRecheckValidationError(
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
        raise AcceptanceRecheckValidationError(
            "per_tenant_backup_schedule_forbidden",
            "4A requires single_platform_schedule",
        )
    if four_a.get("per_tenant_backup_schedules_allowed") is not False:
        raise AcceptanceRecheckValidationError(
            "per_tenant_backup_schedule_forbidden",
            "per_tenant_backup_schedules_allowed must be False",
        )
    if four_a.get("tombstone_storage_schema") != "user_data":
        raise AcceptanceRecheckValidationError(
            "tombstone_schema_violation",
            "tombstones must remain in user_data",
        )
    if tuple(four_a.get("covered_schemas", ())) != REQUIRED_COLLECTIONS:
        raise AcceptanceRecheckValidationError(
            "three_collections_mismatch",
            "4A backup coverage must match three collections",
        )

    for rec in four_a.get("reconciliation_records", []):
        computed = _reconcile_4a_record(rec)
        expected = rec.get("expected_disposition")
        if computed != expected:
            if rec.get("active_legal_hold") is True and expected != "held":
                raise AcceptanceRecheckValidationError(
                    "legal_hold_precedence_violated",
                    f"{rec.get('record_id')} legal hold overridden by {expected!r}",
                )
            if rec.get("tombstoned") is True and expected == "kept":
                raise AcceptanceRecheckValidationError(
                    "tombstone_resurrection_forbidden",
                    f"{rec.get('record_id')} tombstoned record resurrected as kept",
                )
            raise AcceptanceRecheckValidationError(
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
            raise AcceptanceRecheckValidationError(
                "competing_writer_refused",
                f"{schema_name} must have exactly one writer, got {writers!r}",
            )
        writer_role = writers[0]
        if writer_role != expected_schema_writer.get(schema_name):
            raise AcceptanceRecheckValidationError(
                "catalog_writer_boundary_violation",
                f"{schema_name} writer {writer_role!r} violates one-writer schema boundary",
            )
        role_grants = grants.get(writer_role, {})
        for tbl in writer_spec.get("allowed_tables", []):
            if tbl not in role_grants:
                raise AcceptanceRecheckValidationError(
                    "missing_writer_grant",
                    f"{writer_role} missing grant on {tbl}",
                )
        for granted_tbl in role_grants:
            if not granted_tbl.startswith(f"{schema_name}."):
                raise AcceptanceRecheckValidationError(
                    "cross_schema_writer_violation",
                    f"{writer_role} granted write outside {schema_name}: {granted_tbl}",
                )

    for ro_role in ow["read_only_roles"]:
        for tbl, ops in grants.get(ro_role, {}).items():
            write_ops = [op for op in ops if op != "SELECT"]
            if write_ops:
                raise AcceptanceRecheckValidationError(
                    "reader_write_violation",
                    f"read-only role {ro_role} granted {write_ops!r} on {tbl}",
                )

    seen_artifacts: set[str] = set()
    for lease in ow["artifact_writer_leases"]:
        lease_id = lease.get("lease_id", "<unknown>")
        artifact = lease.get("artifact_path", "")
        if artifact in seen_artifacts:
            raise AcceptanceRecheckValidationError(
                "overlapping_artifact_scope",
                f"duplicate lease on {artifact}",
            )
        seen_artifacts.add(artifact)
        writers = lease.get("assigned_writers", [])
        if len(writers) != 1:
            raise AcceptanceRecheckValidationError(
                "competing_writer_refused",
                f"{lease_id} must have exactly one writer",
            )
        if lease.get("reviewer") == writers[0]:
            raise AcceptanceRecheckValidationError(
                "self_review_forbidden",
                f"{lease_id} reviewer equals writer {writers[0]!r}",
            )


def validate_st01_bundle(
    doc_text: str,
    parent_fixture: dict[str, Any],
    st01_fixture: dict[str, Any],
    access_matrix: dict[str, Any],
) -> None:
    """Validate the complete ST01 acceptance & evidence recheck bundle fail-closed."""
    if (
        st01_fixture.get("synthetic_only") is not True
        or st01_fixture.get("contains_real_pii_or_serials") is not False
        or st01_fixture.get("operational_approval_granted") is not False
        or st01_fixture.get("passive_discovery_only") is not True
        or st01_fixture.get("compute_execution_controls_present") is not False
    ):
        raise AcceptanceRecheckValidationError(
            "non_synthetic_or_approval_violation",
            "ST01 fixture must remain synthetic-only, passive-only, and unapproved for prod",
        )

    for pin in st01_fixture.get("pinned_inputs", []):
        target = (ROOT / pin["path"]).resolve()
        if not target.is_file() or not target.is_relative_to(ROOT.resolve()):
            raise AcceptanceRecheckValidationError(
                "pinned_input_missing",
                f"pinned input missing: {pin['path']}",
            )
        actual = "sha256:" + hashlib.sha256(target.read_bytes()).hexdigest()
        if actual != pin["sha256"]:
            raise AcceptanceRecheckValidationError(
                "pinned_digest_mismatch",
                f"{pin['path']}: {actual} != {pin['sha256']}",
            )

    _validate_acceptance_recheck_contract(doc_text, parent_fixture, st01_fixture)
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

    assert ST01_FIXTURE["work_item"] == "UAD-E19-WP21-T01-ST01"
    assert ST01_FIXTURE["issue_number"] == 1484
    assert ST01_FIXTURE["parent_work_item"] == "UAD-E19-WP21-T01"
    assert ST01_FIXTURE["parent_issue_number"] == 1467
    assert ST01_FIXTURE["epic_work_item"] == "UAD-E19-WP21"
    assert ST01_FIXTURE["epic_issue_number"] == 1450
    assert ST01_FIXTURE["deliverables"] == ["docs/agents/handoff.md"]
    assert ST01_FIXTURE["synthetic_only"] is True
    assert ST01_FIXTURE["contains_real_pii_or_serials"] is False
    assert ST01_FIXTURE["operational_approval_granted"] is False
    assert ST01_FIXTURE["passive_discovery_only"] is True
    assert ST01_FIXTURE["compute_execution_controls_present"] is False

    self_text = Path(__file__).read_text(encoding="utf-8")
    for label, text in (
        ("handoff.md", DOC_TEXT),
        ("e19-wp21-handoff.json", PARENT_FIXTURE_TEXT),
        ("verify_acceptance_recheck_eviden.json", ST01_FIXTURE_TEXT),
        ("test_e19_wp21_st01", self_text),
    ):
        assert LOCAL_HOME_PATH_RE.search(text) is None, label
        for rx, secret_kind in SECRET_PATTERNS:
            assert rx.search(text) is None, (label, secret_kind)


def test_parent_t01_parity_and_log_schema_alignment() -> None:
    PARENT_TESTS.test_doc_parity_diagram_labels_and_pinned_inputs()
    PARENT_TESTS.test_all_relative_links_resolve_inside_repo_and_hygiene_holds()
    PARENT_TESTS.test_tt01_completed_handoff_reconciles_exact_revision_and_hash()
    PARENT_TESTS.test_tt02_blocked_handoff_preserves_writer_and_blocks_promotion()
    PARENT_TESTS.test_tt03_mismatched_digest_and_revision_preserve_writer_and_mark_unresolved()
    PARENT_TESTS.test_tt04_double_writer_and_competing_path_lease_are_refused()
    PARENT_TESTS.test_tt05_unsupported_status_promotion_is_refused_without_changing_writer()
    PARENT_TESTS.test_tt06_three_collection_and_passive_only_boundaries()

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
# 2. Receipt parser positive/negative replay & acceptance recheck invariants
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "case",
    ST01_FIXTURE["acceptance_recheck_contract"]["receipt_parser_replay_cases"],
    ids=[c["case_id"] for c in ST01_FIXTURE["acceptance_recheck_contract"]["receipt_parser_replay_cases"]],
)
def test_st01_receipt_parser_and_recheck_replay_cases(case: dict[str, Any]) -> None:
    validation_errors, outcome = _replay_acceptance_case(PARENT_FIXTURE, case)
    assert validation_errors == case["expected_validation_errors"]

    expected = case["expected_outcome"]
    assert outcome["disposition"] == expected["disposition"]
    assert outcome["reason"] == expected["reason"]
    assert outcome["writer_before"] == expected["writer_before"]
    assert outcome["writer_after"] == expected["writer_after"]
    assert outcome["writer_changed"] is expected["writer_changed"]
    assert outcome["handoff_state"] == expected["handoff_state"]
    assert outcome["status_after"] == expected["status_after"]
    assert outcome["manifest_validated_before_transfer"] is expected["manifest_validated_before_transfer"]


def test_digest_mismatch_preserves_existing_writer_and_marks_unresolved() -> None:
    valid_case = copy.deepcopy(
        ST01_FIXTURE["acceptance_recheck_contract"]["receipt_parser_replay_cases"][0]
    )
    receipt = valid_case["receipt"]
    expectation = valid_case["receiver_expectation"]
    leases = valid_case["active_leases"]

    # Artifact digest mismatch against receiver expectation
    bad_art_receipt = copy.deepcopy(receipt)
    bad_art_receipt["artifact_digests"]["docs/agents/synthetic-handoff-sample.md"] = "sha256:" + "9" * 64
    bad_art_receipt["manifest_sha256"] = VERIFIER.canonical_manifest_sha256(bad_art_receipt)
    bad_art_receipt["next_owner_acknowledgment"]["acknowledged_manifest_sha256"] = bad_art_receipt[
        "manifest_sha256"
    ]
    bad_art_expectation = copy.deepcopy(expectation)
    bad_art_expectation["expected_manifest_sha256"] = bad_art_receipt["manifest_sha256"]

    res_art = VERIFIER.reconcile_handoff(
        bad_art_receipt,
        bad_art_expectation,
        active_leases=leases,
        spec=PARENT_FIXTURE["receipt_spec"],
    )
    assert res_art["disposition"] == "unresolved"
    assert res_art["reason"] == "digest_mismatch"
    assert res_art["writer_before"] == "writer-alpha-docs"
    assert res_art["writer_after"] == "writer-alpha-docs"
    assert res_art["writer_changed"] is False
    assert res_art["handoff_state"] == "unresolved"
    assert res_art["status_after"] == "status::blocked"

    # Tampered sealed field post-sealing (manifest_sha256 mismatch)
    tampered_receipt = copy.deepcopy(receipt)
    tampered_receipt["item"] = "UAD-E19-WP21-ST01-TAMPERED"
    res_tamper = VERIFIER.reconcile_handoff(
        tampered_receipt,
        expectation,
        active_leases={"items": {"UAD-E19-WP21-ST01-TAMPERED": "writer-alpha-docs"}, "paths": leases["paths"]},
        spec=PARENT_FIXTURE["receipt_spec"],
    )
    assert res_tamper["disposition"] == "unresolved"
    assert res_tamper["reason"] == "digest_mismatch"
    assert res_tamper["writer_after"] == "writer-alpha-docs"
    assert res_tamper["writer_changed"] is False
    assert res_tamper["handoff_state"] == "unresolved"


def test_native_and_synthetic_origin_labels_remain_explicitly_separated() -> None:
    valid_receipt = copy.deepcopy(
        ST01_FIXTURE["acceptance_recheck_contract"]["receipt_parser_replay_cases"][0]["receipt"]
    )
    assert valid_receipt["exact_tests"][0]["result_origin"] == "synthetic"
    assert valid_receipt["skips"][0]["result_origin"] == "native"
    assert VERIFIER.validate_receipt_manifest(valid_receipt, PARENT_FIXTURE["receipt_spec"]) == []

    # Synthetic receipt claiming native test without native_execution_verified fails closed
    spoofed = copy.deepcopy(valid_receipt)
    spoofed["exact_tests"][0]["result_origin"] = "native"
    errors = VERIFIER.validate_receipt_manifest(spoofed, PARENT_FIXTURE["receipt_spec"])
    assert "unsupported_status_promotion:synthetic_labeled_as_native" in errors

    # Unknown result_origin fails closed
    unknown_origin = copy.deepcopy(valid_receipt)
    unknown_origin["exact_tests"][0]["result_origin"] = "emulated"
    assert "missing_or_unknown_result_origin:0" in VERIFIER.validate_receipt_manifest(
        unknown_origin, PARENT_FIXTURE["receipt_spec"]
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


# ---------------------------------------------------------------------------
# 3. Fail-closed negative controls (NC-01..NC-23)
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
    elif target == "doc_remove_heading":
        doc_text = doc_text.replace(mutation["old"], mutation["new"], 1)
    elif target == "replay_case":
        case_id = mutation["case_id"]
        for case in st01_fixture["acceptance_recheck_contract"]["receipt_parser_replay_cases"]:
            if case["case_id"] == case_id:
                if "patch_expected" in mutation:
                    case["expected_outcome"].update(mutation["patch_expected"])
                if "patch_validation_errors" in mutation:
                    case["expected_validation_errors"] = list(mutation["patch_validation_errors"])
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
    with pytest.raises(AcceptanceRecheckValidationError) as exc_info:
        validate_st01_bundle(doc_text, parent_fix, st01_fix, matrix)
    assert exc_info.value.code == control["expected_error_code"], (
        control["case_id"],
        exc_info.value.code,
        exc_info.value.detail,
    )


def test_runtime_boundary_negative_controls_fail_closed() -> None:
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
