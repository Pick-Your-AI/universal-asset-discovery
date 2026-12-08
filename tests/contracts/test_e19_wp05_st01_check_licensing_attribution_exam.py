"""Offline stdlib-only ST01 contract tests for UAD-E19-WP05-T01-ST01 (#1435).

Verifies licensing attribution examples in ``docs/catalog/software.md`` against
the synthetic ST01 exam fixture at
``tests/fixtures/architecture/e19-wp05-st01/check_licensing_attribution_exam.json``
and the parent T01 fixture and verifier
(``tests/fixtures/catalog/e19-wp05/software-identity-licensing.json`` and
``tests/contracts/test_e19_wp05_explain_software_identity_licens.py``):

  - All license attribution examples identify declared/source evidence,
    maintainer ``concluded_review``, ``redistribution_decision``, and platform
    compatibility states separately without treating a package or marketing label
    or ``public_access: true`` as approval.
  - SPDX expression parsing always emits ``permission: "not_verified"``,
    ``NOASSERTION``/``NONE`` stay distinct, and declared compatibility never
    auto-promotes into ``observed_supported``.
  - Bounded-cardinality labels (closed enum sets aligned with
    ``ops/observability/log-schema.json``; zero unit/tenant/serial keys) and
    single-line scrubbed messages (<=256 chars, no newlines/UUIDs/markers).
  - Restricted lineage isolation via opaque ``auditref://user_data/...`` tokens
    with ``collection_boundary == "user_data_ref_only"``.
  - 4A tombstone and legal-hold precedence on a single platform backup schedule
    (legal_hold > tombstone > expired_ttl > kept).
  - One-writer boundaries across ``user_data``, ``hardware_catalog``,
    ``software_catalog`` (pinned to ``database/architecture/storage/access_matrix.json``)
    and single-writer artifact leases with independent reviewers.
  - Fail-closed negative controls (NC-01..NC-24).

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

DOC_PATH = ROOT / "docs" / "catalog" / "software.md"
PARENT_FIXTURE_PATH = (
    ROOT / "tests" / "fixtures" / "catalog" / "e19-wp05" / "software-identity-licensing.json"
)
PARENT_TEST_PATH = (
    ROOT / "tests" / "contracts" / "test_e19_wp05_explain_software_identity_licens.py"
)
ST01_FIXTURE_PATH = (
    ROOT
    / "tests"
    / "fixtures"
    / "architecture"
    / "e19-wp05-st01"
    / "check_licensing_attribution_exam.json"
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
    (re.compile(r"rk[-_]live_[A-Za-z0-9]{10,}"), "stripe_restricted_key"),
    (re.compile(r"AIza[0-9A-Za-z_-]{20,}"), "google_api_key"),
    (re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"), "jwt"),
)
REQUIRED_COLLECTIONS = ("user_data", "hardware_catalog", "software_catalog")


def _load_module(mod_name: str, path: Path) -> Any:
    """Load a module from path, registering sys.modules before exec_module."""
    existing = sys.modules.get(mod_name)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(mod_name, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[mod_name] = mod
    spec.loader.exec_module(mod)
    return mod


PARENT = _load_module("uad_e19_wp05_st01_parent_t01", PARENT_TEST_PATH)
DOC_TEXT = DOC_PATH.read_text(encoding="utf-8")
PARENT_FIXTURE = json.loads(PARENT_FIXTURE_PATH.read_text(encoding="utf-8"))
ST01_FIXTURE_TEXT = ST01_FIXTURE_PATH.read_text(encoding="utf-8")
ST01_FIXTURE = json.loads(ST01_FIXTURE_TEXT)
ACCESS_MATRIX = json.loads(ACCESS_MATRIX_PATH.read_text(encoding="utf-8"))
LOG_SCHEMA = json.loads(LOG_SCHEMA_PATH.read_text(encoding="utf-8"))


class LicensingExamError(ValueError):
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


def _extract_block(doc_text: str, block_name: str) -> str:
    begin, end = f"<!-- BEGIN {block_name} -->", f"<!-- END {block_name} -->"
    if doc_text.count(begin) != 1 or doc_text.count(end) != 1:
        raise LicensingExamError("missing_doc_matrix_block", f"block {block_name!r} missing")
    return doc_text.split(begin, 1)[1].split(end, 1)[0].strip()


def _parse_markdown_table_rows(block_text: str) -> dict[str, str]:
    rows: dict[str, str] = {}
    for line in block_text.splitlines():
        stripped = line.strip()
        if not stripped.startswith("|") or stripped.startswith("| Case ID") or stripped.startswith("| ---"):
            continue
        cells = [c.strip() for c in stripped.strip("|").split("|")]
        if cells and cells[0].startswith("`") and cells[0].endswith("`"):
            case_id = cells[0].strip("`")
            rows[case_id] = stripped
    return rows


def validate_st01_exam_bundle(
    doc_text: str,
    parent_fixture: dict[str, Any],
    st01_fixture: dict[str, Any],
    access_matrix: dict[str, Any],
    *,
    extra_catalog_claim: dict[str, Any] | None = None,
    spdx_target_collection_override: str | None = None,
    decision_without_review_probe: dict[str, Any] | None = None,
) -> None:
    """Validate the ST01 licensing attribution exam bundle end-to-end, failing closed."""
    # 1. Synthetic-only and passive-only baseline guards
    if (
        st01_fixture.get("synthetic_only") is not True
        or st01_fixture.get("contains_real_pii_or_serials") is not False
        or st01_fixture.get("contains_real_device_values") is not False
        or st01_fixture.get("operational_approval_granted") is not False
        or st01_fixture.get("passive_discovery_only") is not True
        or st01_fixture.get("compute_execution_controls_present") is not False
    ):
        raise LicensingExamError(
            "non_synthetic_or_approval_violation",
            "ST01 fixture must remain synthetic-only, passive-only, and unapproved for prod",
        )

    # 2. Pinned input SHA-256 digests
    for pin in st01_fixture.get("pinned_inputs", []):
        target = (ROOT / pin["path"]).resolve()
        if not target.is_file() or not str(target).startswith(str(ROOT)):
            raise LicensingExamError("pinned_input_missing", f"{pin['path']} missing")
        actual = "sha256:" + hashlib.sha256(target.read_bytes()).hexdigest()
        if actual != pin["sha256"]:
            raise LicensingExamError(
                "pinned_input_digest_mismatch",
                f"{pin['path']}: {actual} != {pin['sha256']}",
            )

    # 3. Licensing attribution exam vs docs/catalog/software.md and contracts
    exam = st01_fixture["licensing_attribution_exam"]
    if tuple(exam.get("three_collections", ())) != REQUIRED_COLLECTIONS:
        raise LicensingExamError(
            "three_collections_mismatch",
            f"unexpected collections {exam.get('three_collections')!r}",
        )

    matrix_block = _extract_block(doc_text, exam["doc_matrix_block"])
    doc_rows = _parse_markdown_table_rows(matrix_block)
    parent_cases = {c["case_id"]: c for c in parent_fixture["licensing_attribution_cases"]}

    # Validate catalog_dataset and optional injected catalog claim for forbidden keys
    if PARENT.SW_CATALOG_MODEL.validate(parent_fixture["catalog_dataset"]) != []:
        raise LicensingExamError("catalog_contract_failed", "parent catalog_dataset failed contract")
    if extra_catalog_claim is not None:
        res_leak = PARENT.SW_LICENSING.LicensingStore().apply(extra_catalog_claim)
        if res_leak["disposition"] == "refused":
            raise LicensingExamError("catalog_forbidden_key_leak", res_leak["reason"])

    if spdx_target_collection_override is not None:
        spdx_neg = PARENT.SW_SPDX.SpdxClaimStore().apply({
            "target_collection": spdx_target_collection_override,
            "operation": "parse",
            "expression": "MIT",
        })
        if spdx_neg["disposition"] == "refused":
            raise LicensingExamError(spdx_neg["reason"], "SPDX refused non-software_catalog target")

    if decision_without_review_probe is not None:
        neg_store = PARENT.SW_LICENSING.LicensingStore()
        neg_store.apply({
            "operation": "submit_claim",
            "license_claim_id": "lc-st01-no-review-probe",
            "product_id": "uad-sw-prod:example-suite",
            "source": "submitted",
            "declared_license": {"spdx": "MIT"},
            "public_access": bool(decision_without_review_probe.get("public_access", True)),
        })
        neg_dec = neg_store.apply({
            "operation": "set_decision",
            "license_claim_id": "lc-st01-no-review-probe",
            "decision": "approved",
            "reason": "probe without review",
            "actor": "synthetic-actor",
            "at": "2026-12-02T00:00:00Z",
        })
        if neg_dec["disposition"] == "refused":
            raise LicensingExamError(neg_dec["reason"], "decision refused before review")

    lic_store = PARENT.SW_LICENSING.LicensingStore()
    spdx_store = PARENT.SW_SPDX.SpdxClaimStore()

    for expected_case in exam["exam_cases"]:
        cid = expected_case["case_id"]
        if cid not in doc_rows:
            raise LicensingExamError("missing_doc_matrix_case", f"{cid} missing from docs/catalog/software.md")
        row_text = doc_rows[cid]
        for token in expected_case.get("doc_row_tokens", []):
            if token not in row_text:
                raise LicensingExamError("doc_matrix_token_mismatch", f"{cid} missing {token!r}")

        if cid not in parent_cases:
            raise LicensingExamError("missing_parent_case", f"{cid} missing from parent fixture")
        p_case = parent_cases[cid]

        last_claim: dict[str, Any] | None = None
        last_res: dict[str, Any] | None = None
        for op in p_case["licensing_ops"]:
            res = lic_store.apply(copy.deepcopy(op))
            if res["disposition"] != "accepted":
                raise LicensingExamError("licensing_op_refused", f"{cid}: {res}")
            last_res = res
            if "claim" in res:
                last_claim = res["claim"]

        assert last_claim is not None
        actual_decision = last_claim["redistribution_decision"]["decision"]
        expected_decision = expected_case["expected_decision"]

        if expected_case.get("declared_marketing_label") is not None and expected_decision == "approved":
            raise LicensingExamError(
                "marketing_label_cannot_auto_approve",
                f"{cid}: marketing label cannot auto-approve redistribution",
            )
        if expected_case.get("public_access") is True and actual_decision == "held" and expected_decision == "approved":
            raise LicensingExamError(
                "public_access_cannot_auto_approve",
                f"{cid}: public_access=true cannot promote held claim to approved",
            )
        if actual_decision != expected_decision:
            raise LicensingExamError(
                "decision_mismatch",
                f"{cid}: actual {actual_decision!r} != expected {expected_decision!r}",
            )
        if last_claim["declared_license"]["spdx"] != expected_case["declared_spdx"]:
            raise LicensingExamError("declared_spdx_mismatch", cid)
        if last_claim["declared_license"]["marketing_label"] != expected_case["declared_marketing_label"]:
            raise LicensingExamError("declared_marketing_label_mismatch", cid)
        if last_claim["concluded_review"]["concluded"]["license_kind"] != expected_case["expected_concluded_kind"]:
            raise LicensingExamError("concluded_kind_mismatch", cid)
        if expected_case.get("public_access") is True and last_res is not None:
            if last_claim["public_access"] is not True:
                raise LicensingExamError("public_access_mismatch", cid)

        if "spdx_op" in p_case:
            spdx_res = spdx_store.apply(copy.deepcopy(p_case["spdx_op"]))
            if spdx_res["disposition"] != "accepted":
                raise LicensingExamError("spdx_op_refused", f"{cid}: {spdx_res}")
            spdx_claim = spdx_res["record"]["claim"]
            if expected_case["expected_spdx_permission"] != "not_verified":
                raise LicensingExamError(
                    "spdx_permission_must_stay_not_verified",
                    f"{cid}: expected_spdx_permission cannot be {expected_case['expected_spdx_permission']!r}",
                )
            if spdx_claim["permission"] != "not_verified":
                raise LicensingExamError("spdx_permission_must_stay_not_verified", cid)
            if expected_case["expected_spdx_list_status"] is not None:
                if spdx_claim["list_status"] != expected_case["expected_spdx_list_status"]:
                    raise LicensingExamError("spdx_list_status_mismatch", cid)

        compat_store = PARENT.SW_COMPAT.CompatibilityStore()
        for compat_claim in p_case["compat_claims"]:
            compat_store.admit(copy.deepcopy(compat_claim))
        q = p_case["compat_query"]
        first_claim = p_case["compat_claims"][0]
        compat_res = compat_store.resolve(
            first_claim["product"],
            first_claim["release"],
            q["os_family"],
            q["os_version"],
        )
        all_declared_only = all(c["kind"] == "declared" for c in p_case["compat_claims"])
        if all_declared_only and expected_case["expected_compat_outcome"] == "observed_supported":
            raise LicensingExamError(
                "declared_compat_cannot_promote_to_observed",
                f"{cid}: declared-only compat cannot promote to observed_supported",
            )
        if compat_res["outcome"] != expected_case["expected_compat_outcome"]:
            raise LicensingExamError(
                "compat_outcome_mismatch",
                f"{cid}: {compat_res['outcome']!r} != {expected_case['expected_compat_outcome']!r}",
            )
        if expected_case["expected_stale_evidence"] is not None:
            if compat_res.get("stale_evidence") is not expected_case["expected_stale_evidence"]:
                raise LicensingExamError("compat_stale_evidence_mismatch", cid)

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
                raise LicensingExamError(
                    "unbounded_label_cardinality",
                    f"{evt_id} uses forbidden/unbounded label key {key!r}",
                )
            if key in allowed_enums and val not in allowed_enums[key]:
                raise LicensingExamError(
                    "undeclared_label_value",
                    f"{evt_id} label {key}={val!r} outside bounded enum",
                )
        if set(labels.keys()) != allowed_label_keys:
            raise LicensingExamError(
                "unbounded_label_cardinality",
                f"{evt_id} label key set mismatch",
            )

        msg = evt.get("message", "")
        if not line_re.fullmatch(msg):
            raise LicensingExamError(
                "multiline_or_unscrubbed_message",
                f"{evt_id} message violates single-line scrubbed regex",
            )
        if UUID_RE.search(msg) or LOCAL_HOME_PATH_RE.search(msg):
            raise LicensingExamError(
                "multiline_or_unscrubbed_message",
                f"{evt_id} message leaks raw UUID or local path",
            )
        for marker in forbidden_markers:
            if marker in msg:
                raise LicensingExamError(
                    "multiline_or_unscrubbed_message",
                    f"{evt_id} message leaks forbidden marker {marker!r}",
                )
        for rx, secret_label in SECRET_PATTERNS:
            if rx.search(msg):
                raise LicensingExamError(
                    "multiline_or_unscrubbed_message",
                    f"{evt_id} message leaks secret pattern {secret_label}",
                )

        audit_ref = evt.get("audit_ref")
        boundary = evt.get("collection_boundary")
        if audit_ref is not None:
            if not isinstance(audit_ref, str) or ".." in audit_ref or not audit_ref_re.fullmatch(audit_ref):
                raise LicensingExamError(
                    "invalid_audit_ref",
                    f"{evt_id} invalid audit_ref {audit_ref!r}",
                )
            if boundary != "user_data_ref_only":
                raise LicensingExamError(
                    "collection_boundary_mismatch",
                    f"{evt_id} collection_boundary {boundary!r} != 'user_data_ref_only'",
                )

    # 5. 4A retention tombstone & legal-hold precedence
    four_a = st01_fixture["four_a_retention_tombstone_precedence"]
    if four_a.get("backup_schedule_mode") != "single_platform_schedule":
        raise LicensingExamError(
            "per_tenant_backup_schedule_forbidden",
            "4A requires single_platform_schedule",
        )
    if four_a.get("per_tenant_backup_schedules_allowed") is not False:
        raise LicensingExamError(
            "per_tenant_backup_schedule_forbidden",
            "per_tenant_backup_schedules_allowed must be False",
        )
    if four_a.get("tombstone_storage_schema") != "user_data":
        raise LicensingExamError(
            "tombstone_schema_violation",
            "tombstones must remain in user_data",
        )
    if tuple(four_a.get("covered_schemas", ())) != REQUIRED_COLLECTIONS:
        raise LicensingExamError(
            "three_collections_mismatch",
            "4A backup coverage must match three collections",
        )

    for rec in four_a.get("reconciliation_records", []):
        computed = _reconcile_4a_record(rec)
        expected = rec.get("expected_disposition")
        if computed != expected:
            if rec.get("active_legal_hold") is True and expected != "held":
                raise LicensingExamError(
                    "legal_hold_precedence_violated",
                    f"{rec.get('record_id')} legal hold overridden by {expected!r}",
                )
            if rec.get("tombstoned") is True and expected == "kept":
                raise LicensingExamError(
                    "tombstone_resurrection_forbidden",
                    f"{rec.get('record_id')} tombstoned record resurrected as kept",
                )
            raise LicensingExamError(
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
            raise LicensingExamError(
                "competing_writer_refused",
                f"{schema_name} must have exactly one writer, got {writers!r}",
            )
        writer_role = writers[0]
        if writer_role != expected_schema_writer.get(schema_name):
            raise LicensingExamError(
                "catalog_writer_boundary_violation",
                f"{schema_name} writer {writer_role!r} violates one-writer schema boundary",
            )
        role_grants = grants.get(writer_role, {})
        for tbl in writer_spec.get("allowed_tables", []):
            if tbl not in role_grants:
                raise LicensingExamError(
                    "missing_writer_grant",
                    f"{writer_role} missing grant on {tbl}",
                )
        for granted_tbl in role_grants:
            if not granted_tbl.startswith(f"{schema_name}."):
                raise LicensingExamError(
                    "cross_schema_writer_violation",
                    f"{writer_role} granted write outside {schema_name}: {granted_tbl}",
                )

    for ro_role in ow["read_only_roles"]:
        for tbl, ops in grants.get(ro_role, {}).items():
            write_ops = [op for op in ops if op != "SELECT"]
            if write_ops:
                raise LicensingExamError(
                    "reader_write_violation",
                    f"read-only role {ro_role} granted {write_ops!r} on {tbl}",
                )

    seen_artifacts: set[str] = set()
    for lease in ow["artifact_writer_leases"]:
        lease_id = lease.get("lease_id", "<unknown>")
        artifact = lease.get("artifact_path", "")
        if artifact in seen_artifacts:
            raise LicensingExamError(
                "overlapping_artifact_scope",
                f"duplicate lease on {artifact}",
            )
        seen_artifacts.add(artifact)
        writers = lease.get("assigned_writers", [])
        if len(writers) != 1:
            raise LicensingExamError(
                "competing_writer_refused",
                f"{lease_id} must have exactly one writer",
            )
        if lease.get("reviewer") == writers[0]:
            raise LicensingExamError(
                "self_review_forbidden",
                f"{lease_id} reviewer equals writer {writers[0]!r}",
            )


# ---------------------------------------------------------------------------
# 1. Deliverables, pinned inputs, and repo hygiene
# ---------------------------------------------------------------------------


def test_st01_deliverables_pinned_inputs_and_repo_hygiene() -> None:
    assert DOC_PATH.is_file(), DOC_PATH
    assert PARENT_FIXTURE_PATH.is_file(), PARENT_FIXTURE_PATH
    assert PARENT_TEST_PATH.is_file(), PARENT_TEST_PATH
    assert ST01_FIXTURE_PATH.is_file(), ST01_FIXTURE_PATH
    assert ACCESS_MATRIX_PATH.is_file(), ACCESS_MATRIX_PATH
    assert LOG_SCHEMA_PATH.is_file(), LOG_SCHEMA_PATH

    assert not (ROOT / "db").exists()
    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()

    assert ST01_FIXTURE["work_item"] == "UAD-E19-WP05-T01-ST01"
    assert ST01_FIXTURE["issue_number"] == 1435
    assert ST01_FIXTURE["parent_work_item"] == "UAD-E19-WP05-T01"
    assert ST01_FIXTURE["parent_issue_number"] == 1414
    assert ST01_FIXTURE["deliverables"] == ["docs/catalog/software.md"]
    assert ST01_FIXTURE["synthetic_only"] is True
    assert ST01_FIXTURE["contains_real_pii_or_serials"] is False
    assert ST01_FIXTURE["contains_real_device_values"] is False
    assert ST01_FIXTURE["operational_approval_granted"] is False
    assert ST01_FIXTURE["passive_discovery_only"] is True
    assert ST01_FIXTURE["compute_execution_controls_present"] is False

    self_text = Path(__file__).read_text(encoding="utf-8")
    for label, text in (
        ("software.md", DOC_TEXT),
        ("check_licensing_attribution_exam.json", ST01_FIXTURE_TEXT),
        ("test_e19_wp05_st01", self_text),
    ):
        assert LOCAL_HOME_PATH_RE.search(text) is None, label
        for rx, secret_kind in SECRET_PATTERNS:
            assert rx.search(text) is None, (label, secret_kind)


def test_log_schema_enum_and_regex_alignment() -> None:
    policy = ST01_FIXTURE["bounded_cardinality_and_logging_policy"]
    assert policy["audit_ref_regex"] == LOG_SCHEMA["properties"]["audit_ref"]["pattern"]
    assert policy["single_line_message_regex"] == LOG_SCHEMA["properties"]["message"]["pattern"]
    assert policy["allowed_label_enums"]["component"] == LOG_SCHEMA["properties"]["component"]["enum"]
    assert policy["allowed_label_enums"]["stage"] == LOG_SCHEMA["$defs"]["bounded_context"]["properties"]["stage"]["enum"]
    assert policy["allowed_label_enums"]["outcome"] == LOG_SCHEMA["properties"]["outcome"]["enum"]
    assert policy["allowed_label_enums"]["error_code"] == LOG_SCHEMA["properties"]["error_code"]["enum"]
    assert policy["allowed_label_enums"]["environment"] == LOG_SCHEMA["$defs"]["bounded_context"]["properties"]["environment"]["enum"]
    assert policy["allowed_label_enums"]["source_namespace"] == LOG_SCHEMA["$defs"]["bounded_context"]["properties"]["source_namespace"]["enum"]


# ---------------------------------------------------------------------------
# 2. Positive controls & parent T01 parity
# ---------------------------------------------------------------------------


def test_st01_exam_bundle_and_parent_t01_checks_pass() -> None:
    PARENT.test_e19_wp05_deliverables_and_repo_hygiene()
    PARENT.test_source_pins_match_repository_sha256_digests()
    PARENT.test_catalog_dataset_validates_and_round_trips_identity_tuples()
    PARENT.test_licensing_attribution_separates_evidence_review_decision_and_compat()

    validate_st01_exam_bundle(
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
    assert case["case_id"]
    validate_st01_exam_bundle(
        DOC_TEXT,
        copy.deepcopy(PARENT_FIXTURE),
        copy.deepcopy(ST01_FIXTURE),
        copy.deepcopy(ACCESS_MATRIX),
    )


# ---------------------------------------------------------------------------
# 3. Fail-closed negative controls (NC-01..NC-24)
# ---------------------------------------------------------------------------


def _run_negative_mutation(
    doc_text: str,
    parent_fixture: dict[str, Any],
    st01_fixture: dict[str, Any],
    access_matrix: dict[str, Any],
    mutation: dict[str, Any],
) -> None:
    target = mutation["target"]
    kwargs: dict[str, Any] = {}

    if target == "set_decision_without_review":
        kwargs["decision_without_review_probe"] = {"public_access": mutation.get("public_access", True)}
    elif target == "exam_case_field":
        cid = mutation["case_id"]
        for c in st01_fixture["licensing_attribution_exam"]["exam_cases"]:
            if c["case_id"] == cid:
                c.update(mutation["patch"])
    elif target == "inject_catalog_unit_key":
        kwargs["extra_catalog_claim"] = {
            "operation": "submit_claim",
            "license_claim_id": "lc-st01-neg-unit-leak",
            "product_id": "uad-sw-prod:example-suite",
            "source": "observed",
            "declared_license": {"spdx": "MIT"},
            "public_access": False,
            mutation["field"]: mutation["value"],
        }
    elif target == "spdx_wrong_collection":
        kwargs["spdx_target_collection_override"] = mutation["target_collection"]
    elif target == "strip_doc_token":
        doc_text = doc_text.replace(mutation["replace_from"], mutation["replace_to"])
    elif target == "corrupt_pin_digest":
        for pin in st01_fixture["pinned_inputs"]:
            if pin["path"] == mutation["path"]:
                pin["sha256"] = "sha256:" + ("0" * 64)
    elif target == "top_level_field":
        st01_fixture.update(mutation["patch"])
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

    validate_st01_exam_bundle(
        doc_text,
        parent_fixture,
        st01_fixture,
        access_matrix,
        **kwargs,
    )


@pytest.mark.parametrize(
    "control",
    ST01_FIXTURE["negative_controls"],
    ids=[c["case_id"] for c in ST01_FIXTURE["negative_controls"]],
)
def test_st01_negative_controls_fail_closed(control: dict[str, Any]) -> None:
    with pytest.raises(LicensingExamError) as exc_info:
        _run_negative_mutation(
            DOC_TEXT,
            copy.deepcopy(PARENT_FIXTURE),
            copy.deepcopy(ST01_FIXTURE),
            copy.deepcopy(ACCESS_MATRIX),
            control["mutation"],
        )
    assert exc_info.value.code == control["expected_error_code"], (
        control["case_id"],
        exc_info.value.code,
        exc_info.value.detail,
    )
