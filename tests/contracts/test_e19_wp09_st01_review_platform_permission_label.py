"""Offline stdlib-only ST01 contract tests for UAD-E19-WP09-T01-ST01 (#1439).

Verifies platform permission labels, device policy, approved least privilege,
permission refusal behavior, browser/background restrictions, fixture-to-native
evidence tags, and missing native receipt representation in
``docs/platforms/support.md`` and ``collector-capabilities-matrix.json`` via
``tests/fixtures/architecture/e19-wp09-st01/review_platform_permission_label.json``:

  - Every platform in ``project/platform-matrix.yaml`` (all 22) has an explicit
    permission label entry listing device policy, approved least privilege,
    permission refusal behavior, and browser or background restrictions.
  - Permission refusal (``failed`` / ``restricted`` / ``denied``) stays strictly
    distinct from ``unsupported`` and ``unverified`` across Android, Apple MDM,
    Network SNMPv3, BOINC, Folding@home, Fleet, and osquery contracts.
  - Fixture-to-native evidence tags separate synthetic receipts
    (``F0-synthetic-offline`` / ``F1-replay-golden``) from native ``F3-approved-native``;
    missing native receipts remain explicit (``receipt_present: false``,
    ``native_receipt_status: "missing"``, ``skipped_tests_inferred_native: false``).
  - Bounded-cardinality labels (aligned to ``ops/observability/log-schema.json``),
    single-line scrubbed messages, and ``auditref://user_data/...`` tokens with
    ``collection_boundary == "user_data_ref_only"``.
  - 4A retention tombstone & legal-hold precedence on a single platform backup
    schedule (``legal_hold > tombstone > expired_ttl > kept``).
  - One-writer boundaries across ``user_data``, ``hardware_catalog``, and
    ``software_catalog`` pinned to ``database/architecture/storage/access_matrix.json``,
    plus single-writer artifact leases with independent reviewers.
  - Fail-closed negative controls (``NC-01``..``NC-22``).

100% offline, Python 3.12+ stdlib + pytest only, synthetic fixtures only.
"""
from __future__ import annotations

import copy
import hashlib
import hmac
import importlib.util
import json
from pathlib import Path
import re
import sys
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing"

DOC_PATH = ROOT / "docs" / "platforms" / "support.md"
PARENT_FIXTURE_PATH = (
    ROOT / "tests" / "fixtures" / "platform-support" / "e19-wp09" / "collector-capabilities-matrix.json"
)
PARENT_VERIFIER_PATH = (
    ROOT / "tests" / "contracts" / "e19_wp09_publish_tested_untested_collecto.py"
)
PARENT_TEST_PATH = (
    ROOT / "tests" / "contracts" / "test_e19_wp09_publish_tested_untested_collecto.py"
)
ST01_FIXTURE_PATH = (
    ROOT
    / "tests"
    / "fixtures"
    / "architecture"
    / "e19-wp09-st01"
    / "review_platform_permission_label.json"
)
PLATFORM_MATRIX_PATH = ROOT / "project" / "platform-matrix.yaml"
OBS_SCHEMA_PATH = ROOT / "schemas" / "observations" / "v1.json"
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
    (re.compile(r"rk[-_]live_[A-Za-z0-9]{10,}"), "stripe_restricted_key"),
    (re.compile(r"AIza[0-9A-Za-z_-]{20,}"), "google_api_key"),
    (re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"), "jwt"),
)
REQUIRED_COLLECTIONS = ("user_data", "hardware_catalog", "software_catalog")


def _load_module(mod_name: str, path: Path) -> Any:
    """Load a module from disk, registering a unique sys.modules key before exec_module."""
    existing = sys.modules.get(mod_name)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(mod_name, path)
    assert spec is not None and spec.loader is not None, path
    mod = importlib.util.module_from_spec(spec)
    sys.modules[mod_name] = mod
    spec.loader.exec_module(mod)
    return mod


PARENT_VERIFIER = _load_module("uad_e19_wp09_st01_parent_verifier", PARENT_VERIFIER_PATH)
PARENT_TESTS = _load_module("uad_e19_wp09_st01_parent_tests", PARENT_TEST_PATH)

DOC_TEXT = DOC_PATH.read_text(encoding="utf-8")
PARENT_FIXTURE_TEXT = PARENT_FIXTURE_PATH.read_text(encoding="utf-8")
PARENT_FIXTURE = json.loads(PARENT_FIXTURE_TEXT)
ST01_FIXTURE_TEXT = ST01_FIXTURE_PATH.read_text(encoding="utf-8")
ST01_FIXTURE = json.loads(ST01_FIXTURE_TEXT)
PLATFORM_MATRIX = json.loads(PLATFORM_MATRIX_PATH.read_text(encoding="utf-8"))
OBS_SCHEMA = json.loads(OBS_SCHEMA_PATH.read_text(encoding="utf-8"))
LOG_SCHEMA = json.loads(LOG_SCHEMA_PATH.read_text(encoding="utf-8"))
ACCESS_MATRIX = json.loads(ACCESS_MATRIX_PATH.read_text(encoding="utf-8"))


class PermissionLabelValidationError(ValueError):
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


def _verify_permission_label_bindings(
    doc_text: str,
    parent_fixture: dict[str, Any],
    st01_fixture: dict[str, Any],
) -> None:
    """Verify ST01 permission labels in both Markdown and parent fixture."""
    contract = st01_fixture["permission_label_review_contract"]
    if tuple(contract.get("three_collections", ())) != REQUIRED_COLLECTIONS:
        raise PermissionLabelValidationError(
            "three_collections_mismatch",
            f"unexpected collections {contract.get('three_collections')!r}",
        )

    doc_perm_rows = PARENT_VERIFIER.parse_markdown_table(doc_text, "permission-labels-matrix")
    fix_perm_rows = parent_fixture["permission_labels"]
    doc_by_id = {r["Label ID"].strip("`"): r for r in doc_perm_rows}
    fix_by_id = {r["label_id"]: r for r in fix_perm_rows}

    required_ids = contract["required_permission_label_ids"]
    if list(doc_by_id.keys()) != required_ids or list(fix_by_id.keys()) != required_ids:
        raise PermissionLabelValidationError(
            "permission_matrix_drift",
            "permission label ID ordering or set drifted from ST01 contract",
        )

    for binding in contract["expected_permission_label_bindings"]:
        lid = binding["label_id"]
        doc_row = doc_by_id[lid]
        fix_row = fix_by_id[lid]

        if fix_row.get("platforms") != binding["platforms"]:
            raise PermissionLabelValidationError(
                "permission_matrix_drift",
                f"{lid} platforms {fix_row.get('platforms')!r} != {binding['platforms']!r}",
            )
        if fix_row.get("sources") != binding["sources"]:
            raise PermissionLabelValidationError(
                "permission_matrix_drift",
                f"{lid} sources {fix_row.get('sources')!r} != {binding['sources']!r}",
            )

        doc_sources = [s.strip(" `") for s in doc_row["Collector Source"].split(",") if s.strip()]
        if doc_sources != binding["sources"]:
            raise PermissionLabelValidationError(
                "permission_matrix_drift",
                f"{lid} Markdown sources {doc_sources!r} != {binding['sources']!r}",
            )

        checks = (
            ("Device Policy", "device_policy", "required_policy_tokens"),
            ("Approved Least Privilege", "least_privilege", "required_privilege_tokens"),
            ("Permission Refusal Behavior", "permission_refusal_behavior", "required_refusal_tokens"),
            ("Browser or Background Restrictions", "browser_or_background_restrictions", "required_restriction_tokens"),
        )
        for doc_col, fix_key, token_key in checks:
            doc_val = doc_row.get(doc_col, "")
            fix_val = fix_row.get(fix_key, "")
            for tok in binding[token_key]:
                if tok not in doc_val or tok not in fix_val:
                    raise PermissionLabelValidationError(
                        "missing_permission_label_tokens",
                        f"{lid} missing token {tok!r} in {doc_col}/{fix_key}",
                    )


def _verify_bounded_logging_and_audit_refs(st01_fixture: dict[str, Any]) -> None:
    """Enforce closed-enum labels, single-line scrubbed messages, and auditref://user_data/..."""
    policy = st01_fixture["bounded_cardinality_and_logging_policy"]
    allowed_keys = set(policy["allowed_label_keys"])
    forbidden_unbounded = set(policy["forbidden_unbounded_keys"])
    allowed_enums = {k: set(v) for k, v in policy["allowed_label_enums"].items()}
    line_re = re.compile(policy["single_line_message_regex"])
    audit_ref_re = re.compile(policy["audit_ref_regex"])
    forbidden_markers = tuple(policy["synthetic_forbidden_markers"])

    for evt in policy["positive_inspection_events"]:
        evt_id = evt.get("event_id", "<unknown>")
        labels = evt.get("labels", {})
        for key, val in labels.items():
            if key in forbidden_unbounded or key not in allowed_keys:
                raise PermissionLabelValidationError(
                    "unbounded_label_cardinality",
                    f"{evt_id} uses forbidden/unbounded label key {key!r}",
                )
            if key in allowed_enums and val not in allowed_enums[key]:
                raise PermissionLabelValidationError(
                    "undeclared_label_value",
                    f"{evt_id} label {key}={val!r} outside bounded enum",
                )
        if set(labels.keys()) != allowed_keys:
            raise PermissionLabelValidationError(
                "unbounded_label_cardinality",
                f"{evt_id} label key set mismatch",
            )

        msg = evt.get("message", "")
        if not line_re.fullmatch(msg):
            raise PermissionLabelValidationError(
                "multiline_or_unscrubbed_message",
                f"{evt_id} message violates single-line scrubbed regex",
            )
        if UUID_RE.search(msg) or LOCAL_HOME_PATH_RE.search(msg):
            raise PermissionLabelValidationError(
                "multiline_or_unscrubbed_message",
                f"{evt_id} message leaks raw UUID or local path",
            )
        for marker in forbidden_markers:
            if marker in msg:
                raise PermissionLabelValidationError(
                    "multiline_or_unscrubbed_message",
                    f"{evt_id} message leaks forbidden marker {marker!r}",
                )
        for rx, secret_label in SECRET_PATTERNS:
            if rx.search(msg):
                raise PermissionLabelValidationError(
                    "multiline_or_unscrubbed_message",
                    f"{evt_id} message leaks secret pattern {secret_label}",
                )

        audit_ref = evt.get("audit_ref")
        boundary = evt.get("collection_boundary")
        if audit_ref is not None:
            if not isinstance(audit_ref, str) or ".." in audit_ref or not audit_ref_re.fullmatch(audit_ref):
                raise PermissionLabelValidationError(
                    "invalid_audit_ref",
                    f"{evt_id} invalid audit_ref {audit_ref!r}",
                )
            if boundary != "user_data_ref_only":
                raise PermissionLabelValidationError(
                    "collection_boundary_mismatch",
                    f"{evt_id} collection_boundary {boundary!r} != 'user_data_ref_only'",
                )


def _verify_four_a_precedence(st01_fixture: dict[str, Any]) -> None:
    """Enforce ADR 0003 4A retention tombstone and legal-hold precedence."""
    four_a = st01_fixture["four_a_retention_tombstone_precedence"]
    if four_a.get("backup_schedule_mode") != "single_platform_schedule":
        raise PermissionLabelValidationError(
            "per_tenant_backup_schedule_forbidden",
            "4A requires single_platform_schedule",
        )
    if four_a.get("per_tenant_backup_schedules_allowed") is not False:
        raise PermissionLabelValidationError(
            "per_tenant_backup_schedule_forbidden",
            "per_tenant_backup_schedules_allowed must be False",
        )
    if four_a.get("tombstone_storage_schema") != "user_data":
        raise PermissionLabelValidationError(
            "tombstone_schema_violation",
            "tombstones must remain in user_data",
        )
    if tuple(four_a.get("covered_schemas", ())) != REQUIRED_COLLECTIONS:
        raise PermissionLabelValidationError(
            "three_collections_mismatch",
            "4A backup coverage must match three collections",
        )

    for rec in four_a.get("reconciliation_records", []):
        computed = _reconcile_4a_record(rec)
        expected = rec.get("expected_disposition")
        if computed != expected:
            if rec.get("active_legal_hold") is True and expected != "held":
                raise PermissionLabelValidationError(
                    "legal_hold_precedence_violated",
                    f"{rec.get('record_id')} legal hold overridden by {expected!r}",
                )
            if rec.get("tombstoned") is True and expected == "kept":
                raise PermissionLabelValidationError(
                    "tombstone_resurrection_forbidden",
                    f"{rec.get('record_id')} tombstoned record resurrected as kept",
                )
            raise PermissionLabelValidationError(
                "four_a_reconciliation_mismatch",
                f"{rec.get('record_id')} computed {computed!r} != {expected!r}",
            )


def _verify_one_writer_boundaries(
    st01_fixture: dict[str, Any], access_matrix: dict[str, Any]
) -> None:
    """Enforce PostgreSQL one-writer role boundaries and single-writer artifact leases."""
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
            raise PermissionLabelValidationError(
                "competing_writer_refused",
                f"{schema_name} must have exactly one writer, got {writers!r}",
            )
        writer_role = writers[0]
        if writer_role != expected_schema_writer.get(schema_name):
            raise PermissionLabelValidationError(
                "catalog_writer_boundary_violation",
                f"{schema_name} writer {writer_role!r} violates one-writer schema boundary",
            )
        role_grants = grants.get(writer_role, {})
        for tbl in writer_spec.get("allowed_tables", []):
            if tbl not in role_grants:
                raise PermissionLabelValidationError(
                    "missing_writer_grant",
                    f"{writer_role} missing grant on {tbl}",
                )
        for granted_tbl in role_grants:
            if not granted_tbl.startswith(f"{schema_name}."):
                raise PermissionLabelValidationError(
                    "cross_schema_writer_violation",
                    f"{writer_role} granted write outside {schema_name}: {granted_tbl}",
                )

    for ro_role in ow["read_only_roles"]:
        for tbl, ops in grants.get(ro_role, {}).items():
            write_ops = [op for op in ops if op != "SELECT"]
            if write_ops:
                raise PermissionLabelValidationError(
                    "reader_write_violation",
                    f"read-only role {ro_role} granted {write_ops!r} on {tbl}",
                )

    seen_artifacts: set[str] = set()
    for lease in ow["artifact_writer_leases"]:
        lease_id = lease.get("lease_id", "<unknown>")
        artifact = lease.get("artifact_path", "")
        if artifact in seen_artifacts:
            raise PermissionLabelValidationError(
                "overlapping_artifact_scope",
                f"duplicate lease on {artifact}",
            )
        seen_artifacts.add(artifact)
        writers = lease.get("assigned_writers", [])
        if len(writers) != 1:
            raise PermissionLabelValidationError(
                "competing_writer_refused",
                f"{lease_id} must have exactly one writer",
            )
        if lease.get("reviewer") == writers[0]:
            raise PermissionLabelValidationError(
                "self_review_forbidden",
                f"{lease_id} reviewer equals writer {writers[0]!r}",
            )


def validate_st01_bundle(
    doc_text: str,
    parent_fixture: dict[str, Any],
    st01_fixture: dict[str, Any],
    platform_matrix: dict[str, Any],
    obs_schema: dict[str, Any],
    access_matrix: dict[str, Any],
) -> None:
    """Validate the ST01 permission-label review bundle end-to-end, failing closed."""
    if (
        st01_fixture.get("synthetic_only") is not True
        or st01_fixture.get("contains_real_pii_or_serials") is not False
        or st01_fixture.get("operational_approval_granted") is not False
        or st01_fixture.get("passive_discovery_only") is not True
        or st01_fixture.get("compute_execution_controls_present") is not False
    ):
        raise PermissionLabelValidationError(
            "non_synthetic_or_approval_violation",
            "ST01 fixture must remain synthetic-only, passive-only, and unapproved for prod",
        )

    try:
        PARENT_VERIFIER.evaluate_support_deliverable(
            doc_text, parent_fixture, platform_matrix, obs_schema, ROOT
        )
    except PARENT_VERIFIER.SupportMatrixValidationError as exc:
        raise PermissionLabelValidationError(exc.code, exc.detail) from exc

    _verify_permission_label_bindings(doc_text, parent_fixture, st01_fixture)
    _verify_bounded_logging_and_audit_refs(st01_fixture)
    _verify_four_a_precedence(st01_fixture)
    _verify_one_writer_boundaries(st01_fixture, access_matrix)


# ---------------------------------------------------------------------------
# 1. Deliverables, pinned SHA-256 inputs, and repo hygiene
# ---------------------------------------------------------------------------


def test_st01_deliverables_pinned_inputs_and_repo_hygiene() -> None:
    assert DOC_PATH.is_file(), DOC_PATH
    assert PARENT_FIXTURE_PATH.is_file(), PARENT_FIXTURE_PATH
    assert PARENT_VERIFIER_PATH.is_file(), PARENT_VERIFIER_PATH
    assert PARENT_TEST_PATH.is_file(), PARENT_TEST_PATH
    assert ST01_FIXTURE_PATH.is_file(), ST01_FIXTURE_PATH
    assert PLATFORM_MATRIX_PATH.is_file(), PLATFORM_MATRIX_PATH
    assert OBS_SCHEMA_PATH.is_file(), OBS_SCHEMA_PATH
    assert LOG_SCHEMA_PATH.is_file(), LOG_SCHEMA_PATH
    assert ACCESS_MATRIX_PATH.is_file(), ACCESS_MATRIX_PATH

    assert not (ROOT / "db").exists()
    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()

    assert ST01_FIXTURE["work_item"] == "UAD-E19-WP09-T01-ST01"
    assert ST01_FIXTURE["issue_number"] == 1439
    assert ST01_FIXTURE["parent_work_item"] == "UAD-E19-WP09-T01"
    assert ST01_FIXTURE["parent_issue_number"] == 1418
    assert ST01_FIXTURE["epic_work_item"] == "UAD-E19-WP09"
    assert ST01_FIXTURE["epic_issue_number"] == 1396
    assert ST01_FIXTURE["deliverables"] == ["docs/platforms/support.md"]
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
        ("docs/platforms/support.md", DOC_TEXT),
        ("review_platform_permission_label.json", ST01_FIXTURE_TEXT),
        ("test_e19_wp09_st01", self_text),
    ):
        assert LOCAL_HOME_PATH_RE.search(text) is None, label
        for rx, secret_kind in SECRET_PATTERNS:
            assert rx.search(text) is None, (label, secret_kind)


# ---------------------------------------------------------------------------
# 2. Parent T01 parity, log-schema alignment, and offline collector replay
# ---------------------------------------------------------------------------


def test_parent_t01_parity_and_log_schema_alignment() -> None:
    PARENT_TESTS.test_deliverable_end_to_end_verification()
    PARENT_TESTS.test_markdown_links_and_hygiene()
    PARENT_TESTS.test_required_core_platforms_and_platform_matrix_alignment()
    PARENT_TESTS.test_dual_source_and_observation_v1_lineage_alignment()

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

    assert len(PARENT_FIXTURE["native_receipts"]) == ST01_FIXTURE["permission_label_review_contract"]["expected_missing_native_receipt_count"]
    for platform, receipt in PARENT_FIXTURE["native_receipts"].items():
        assert receipt["receipt_present"] is False, platform
        assert receipt["native_receipt_status"] == "missing", platform
        assert receipt["skipped_tests_inferred_native"] is False, platform


def test_offline_source_permission_refusal_and_restriction_replay() -> None:
    replay = ST01_FIXTURE["source_permission_replay"]

    # Android capability registry: permission refusal vs Play policy vs unsupported device_control
    android_reg = _load_module(
        "uad_e19_wp09_st01_android_registry",
        ROOT / "collectors" / "android" / "platform" / "capability_registry.py",
    )
    for case in replay["android_cases"]:
        res = android_reg.resolve_capability(
            case["capability_id"],
            api_level=case["api_level"],
            target_sdk=case["target_sdk"],
            permissions=tuple(case["permissions"]),
            enrollment=case["enrollment"],
        )
        assert res["status"] == case["expected_status"], case["case_id"]
        assert res["inferred"] is case["expected_inferred"], case["case_id"]
        assert res["evidence"]["reason_code"] == case["expected_reason_code"], case["case_id"]

    # Apple MDM: error_chain, NotNow/Idle background deferral, BYOD limits, unsupported control
    apple_mdm_dir = ROOT / "collectors" / "apple" / "mdm"
    if str(apple_mdm_dir) not in sys.path:
        sys.path.insert(0, str(apple_mdm_dir))
    apple_mdm = _load_module("uad_e19_wp09_st01_apple_mdm", apple_mdm_dir / "apple_mdm.py")
    apple_fixtures = json.loads((apple_mdm_dir / "fixtures.json").read_text(encoding="utf-8"))
    base_scope = apple_fixtures["base_scope"]
    cases_by_id = {c["id"]: c for c in apple_fixtures["cases"]}
    for case_spec in replay["apple_mdm_cases"]:
        raw_case = cases_by_id[case_spec["case_id"]]
        parsed = apple_mdm.parse_inventory_response(
            raw_case["response"],
            apple_mdm.QueryScope(
                **{**base_scope, **raw_case.get("scope", {}), "command": raw_case["command"]}
            ),
        )
        assert parsed.status == case_spec["expected_status"], case_spec["case_id"]
        assert case_spec["expected_reason"] in parsed.partial_reasons, case_spec["case_id"]
        assert parsed.to_dict()["zero_device_control_commands"] is case_spec["zero_device_control_commands"]

    # Network SNMPv3 owner-signed export: valid walk vs transport/security/write/active-probe refusals
    net_import = _load_module(
        "uad_e19_wp09_st01_network_import",
        ROOT / "collectors" / "network" / "import" / "inventory_import.py",
    )
    net_cases_doc = json.loads(
        (ROOT / "tests" / "fixtures" / "uad" / "e11" / "network" / "import" / "cases.json").read_text(
            encoding="utf-8"
        )
    )
    net_cases_by_name = {c["name"]: c for c in net_cases_doc["cases"]}
    signing_keys = net_cases_doc["signing_keys"]
    for case_name in replay["network_case_names"]:
        case = net_cases_by_name[case_name]
        key_id = case.get("sign_with_key_id", "synthetic-test-key-owner-export-01")
        verify_key = signing_keys[case.get("signing_key_id", "synthetic-test-key-owner-export-01")].encode("utf-8")
        if "export" in case:
            payload = copy.deepcopy(case["export"])
        else:
            payload = copy.deepcopy(net_cases_doc["baseline_export"])
            if "protocol_set" in case:
                payload["protocol"].update(case["protocol_set"])
            if "top_level_set" in case:
                payload.update(case["top_level_set"])
            canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
            payload["signature"] = hmac.new(
                signing_keys[key_id].encode("utf-8"), canonical, hashlib.sha256
            ).hexdigest()
            if case.get("signature_mode") == "tamper_oid_value":
                payload["devices"][0]["oid_values"][0]["value"] = "TAMPERED-SYNTH-OS"
        result = net_import.import_inventory(payload, signature_key=verify_key)
        assert result["valid"] is case["expect"]["valid"], case_name
        got_codes = {e["code"] for e in result["errors"]}
        for expected_code in case["expect"]["error_codes"]:
            assert expected_code in got_codes, (case_name, got_codes)

    # Desktop passive adapters: BOINC, Folding@home, Fleet, osquery
    boinc_client = _load_module(
        "uad_e19_wp09_st01_boinc",
        ROOT / "collectors" / "boinc" / "boinc-rpc-api-integration" / "boinc_rpc_client.py",
    )
    assert {"run_benchmarks", "project_attach", "set_run_mode"} <= set(boinc_client.MUTATING_RPCS)
    assert {"get_host_info", "get_state", "get_cc_status", "get_disk_usage"} <= set(
        boinc_client.ALLOWED_RPC_OPS
    )

    fah_client = _load_module(
        "uad_e19_wp09_st01_fah",
        ROOT / "collectors" / "foldingathome" / "client.py",
    )
    for cmd in ("fold", "pause", "finish"):
        assert fah_client.classify_cmd("state", cmd) == fah_client.Policy.DENY_BY_DEFAULT

    fleet_assessment = _load_module(
        "uad_e19_wp09_st01_fleet",
        ROOT / "collectors" / "fleet" / "assessment.py",
    )
    assert fleet_assessment.observer_request_allowed("GET", "/api/v1/fleet/hosts") is True
    assert fleet_assessment.observer_request_allowed("POST", "/api/v1/fleet/scripts/run") is False

    osq_dir = ROOT / "collectors" / "osquery" / "osquery-integration"
    if str(osq_dir) not in sys.path:
        sys.path.insert(0, str(osq_dir))
    _load_module("osquery_policy", osq_dir / "osquery_policy.py")
    osq_adapter = _load_module("uad_e19_wp09_st01_osquery", osq_dir / "osquery_adapter.py")
    osq_fixture = osq_adapter.load_fixture(
        ROOT / "tests" / "fixtures" / "uad" / "fleet-osquery" / "osquery-integration.json"
    )
    dispositions = {r.disposition for r in osq_adapter.replay(osq_fixture)}
    assert {
        osq_adapter.ACCEPTED,
        osq_adapter.UNSUPPORTED_FOR_OS,
        osq_adapter.OS_PERMISSION_LIMITED,
    } <= dispositions


# ---------------------------------------------------------------------------
# 3. Positive controls (PC-01..PC-06)
# ---------------------------------------------------------------------------


def test_st01_positive_bundle_passes() -> None:
    validate_st01_bundle(
        DOC_TEXT,
        copy.deepcopy(PARENT_FIXTURE),
        copy.deepcopy(ST01_FIXTURE),
        copy.deepcopy(PLATFORM_MATRIX),
        copy.deepcopy(OBS_SCHEMA),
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
        copy.deepcopy(PLATFORM_MATRIX),
        copy.deepcopy(OBS_SCHEMA),
        copy.deepcopy(ACCESS_MATRIX),
    )


# ---------------------------------------------------------------------------
# 4. Fail-closed negative controls (NC-01..NC-22)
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
    elif target == "parent_permission_label":
        lid = mutation["label_id"]
        for row in parent_fixture["permission_labels"]:
            if row["label_id"] == lid:
                row.update(mutation["patch"])
    elif target == "doc_replace":
        assert mutation["old"] in doc_text
        doc_text = doc_text.replace(mutation["old"], mutation["new"], 1)
    elif target == "parent_native_receipt":
        parent_fixture["native_receipts"][mutation["platform"]].update(mutation["patch"])
    elif target == "parent_reconciliation_row":
        scope = mutation["platform_scope"]
        for row in parent_fixture["evidence_reconciliation"]:
            if row["platform_scope"] == scope:
                row.update(mutation["patch"])
    elif target == "parent_sample":
        parent_fixture["synthetic_samples"][mutation["sample_key"]].update(mutation["patch"])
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
        st01_fixture["one_writer_boundaries"]["schema_writers"][mutation["schema"]].update(
            mutation["patch"]
        )
    elif target == "access_matrix_grant":
        access_matrix["grants"][mutation["role"]][mutation["table"]] = list(mutation["operations"])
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
    with pytest.raises(PermissionLabelValidationError) as exc_info:
        validate_st01_bundle(
            doc_text,
            parent_fix,
            st01_fix,
            copy.deepcopy(PLATFORM_MATRIX),
            copy.deepcopy(OBS_SCHEMA),
            matrix,
        )
    assert exc_info.value.code == control["expected_error_code"], (
        control["case_id"],
        exc_info.value.code,
        exc_info.value.detail,
    )
