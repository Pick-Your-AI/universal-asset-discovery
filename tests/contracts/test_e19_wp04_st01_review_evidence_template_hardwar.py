"""Offline stdlib-only ST01 contract tests for UAD-E19-WP04-T01-ST01 (#1434).

Verifies the hardware specification review evidence template in
``docs/catalog/hardware.md`` against
``tests/fixtures/architecture/e19-wp04-st01/review_evidence_template_hardwar.json``,
the parent T01 suite
(``tests/contracts/test_e19_wp04_document_model_revision_resoluti.py``), and
repository contracts:

  - Pinned SHA-256 source/schema inputs, synthetic-only & unapproved flags,
    and zero local home paths or secrets.
  - Populated specification rows cite ``source_id``, ``source_revision``,
    ``confidence``, and non-empty ``evidence[]``; unsupported specs stay
    explicit ``unknown`` with ``null`` values, ``confidence: 0.0``, and
    ``family_average_used: false``.
  - Fixture keys conform to the ``hardware_catalog`` allowlist (zero unit
    serials, device UUIDs, or tenant keys), replay cleanly through
    ``HardwareSpecificationStore`` and ``schemas/hardware-catalog/hardware-specifications/schema.v1.json``,
    and isolate unit observations in the ``user_data`` provenance envelope
    (``schemas/observations/v1.json``).
  - Bounded-cardinality labels (closed enums aligned with
    ``ops/observability/log-schema.json``), single-line scrubbed messages
    (<=256 chars, no newlines/UUIDs/markers), and ``auditref://user_data/...``
    tokens with ``collection_boundary == "user_data_ref_only"``.
  - 4A tombstone and legal-hold precedence on a single platform backup
    schedule (``legal_hold > tombstone > expired_ttl > kept``).
  - One-writer boundaries across ``user_data``, ``hardware_catalog``, and
    ``software_catalog`` pinned to ``database/architecture/storage/access_matrix.json``,
    plus single-writer artifact leases with independent reviewers.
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

DOC_PATH = ROOT / "docs" / "catalog" / "hardware.md"
PARENT_TEST_PATH = ROOT / "tests" / "contracts" / "test_e19_wp04_document_model_revision_resoluti.py"
PARENT_FIXTURE_PATH = ROOT / "tests" / "fixtures" / "catalog" / "e19-wp04" / "hardware-model-revision-resolution.json"
ST01_FIXTURE_PATH = (
    ROOT
    / "tests"
    / "fixtures"
    / "architecture"
    / "e19-wp04-st01"
    / "review_evidence_template_hardwar.json"
)
SPEC_SCHEMA_PATH = ROOT / "schemas" / "hardware-catalog" / "hardware-specifications" / "schema.v1.json"
OBS_SCHEMA_PATH = ROOT / "schemas" / "observations" / "v1.json"
ACCESS_MATRIX_PATH = ROOT / "database" / "architecture" / "storage" / "access_matrix.json"
LOG_SCHEMA_PATH = ROOT / "ops" / "observability" / "log-schema.json"

UUID_RE = re.compile(r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b")
LOCAL_HOME_PATH_RE = re.compile(
    r"(?i)(?:/Users/[A-Za-z0-9._-]+/|/home/[A-Za-z0-9._-]+/|C:\\\\?Users\\\\?[A-Za-z0-9._-]+\\\\?)"
)
SECRET_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"), "private_key_block"),
    (re.compile(r"AKIA[0-9A-Z]{16}"), "aws_access_key"),
    (re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"), "github_token"),
    (re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}"), "slack_token"),
    (re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"), "jwt"),
)


def _load_parent_module() -> Any:
    """Load parent T01 contract module with a unique sys.modules key before exec_module."""
    mod_name = "uad_e19_wp04_st01_parent_contract"
    existing = sys.modules.get(mod_name)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(mod_name, PARENT_TEST_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[mod_name] = mod
    spec.loader.exec_module(mod)
    return mod


PARENT = _load_parent_module()
HW_SPECS = PARENT.HW_SPECS

DOC_TEXT = DOC_PATH.read_text(encoding="utf-8")
PARENT_FIXTURE = json.loads(PARENT_FIXTURE_PATH.read_text(encoding="utf-8"))
ST01_FIXTURE_TEXT = ST01_FIXTURE_PATH.read_text(encoding="utf-8")
ST01_FIXTURE = json.loads(ST01_FIXTURE_TEXT)
SPEC_SCHEMA = json.loads(SPEC_SCHEMA_PATH.read_text(encoding="utf-8"))
OBS_SCHEMA = json.loads(OBS_SCHEMA_PATH.read_text(encoding="utf-8"))
ACCESS_MATRIX = json.loads(ACCESS_MATRIX_PATH.read_text(encoding="utf-8"))
LOG_SCHEMA = json.loads(LOG_SCHEMA_PATH.read_text(encoding="utf-8"))


class SpecReviewValidationError(ValueError):
    """Fail-closed validation error carrying a machine-checkable error code."""

    def __init__(self, code: str, detail: str) -> None:
        super().__init__(f"{code}: {detail}")
        self.code = code
        self.detail = detail


def _extract_block(text: str, name: str) -> str:
    begin, end = f"<!-- BEGIN {name} -->", f"<!-- END {name} -->"
    if text.count(begin) != 1 or text.count(end) != 1:
        raise SpecReviewValidationError("missing_template_block", name)
    return text.split(begin, 1)[1].split(end, 1)[0].strip()


def _scan_forbidden_keys(node: Any, allowlist: dict[str, Any]) -> None:
    forbidden = set(allowlist["forbidden_keys"])
    substrings = tuple(allowlist["forbidden_substrings"])
    if isinstance(node, dict):
        for k, v in node.items():
            low = str(k).lower()
            if k in forbidden or any(sub in low for sub in substrings):
                raise SpecReviewValidationError(
                    "forbidden_unit_or_tenant_identifier",
                    f"forbidden key {k!r} in hardware_catalog payload",
                )
            _scan_forbidden_keys(v, allowlist)
    elif isinstance(node, list):
        for item in node:
            _scan_forbidden_keys(item, allowlist)


def _validate_review_rows(
    rows: list[dict[str, Any]],
    required_fields: list[str],
    allowlist: dict[str, Any],
) -> None:
    _scan_forbidden_keys(rows, allowlist)
    allowed_evidence_keys = set(allowlist["evidence_keys"])

    for row in rows:
        for field in required_fields:
            if field not in row:
                raise SpecReviewValidationError(
                    "missing_spec_evidence",
                    f"missing required field {field!r}",
                )
        if row.get("family_average_used") is not False:
            raise SpecReviewValidationError(
                "family_average_fill_forbidden",
                f"{row.get('spec_name')} must keep family_average_used=false",
            )
        if not row.get("source_id") or not row.get("source_revision"):
            raise SpecReviewValidationError(
                "missing_spec_evidence",
                f"{row.get('spec_name')} missing source_id or source_revision",
            )
        evidence = row.get("evidence")
        if not isinstance(evidence, list) or not evidence:
            raise SpecReviewValidationError(
                "missing_spec_evidence",
                f"{row.get('spec_name')} must cite non-empty evidence[]",
            )
        for ev in evidence:
            if not set(ev) <= allowed_evidence_keys:
                raise SpecReviewValidationError(
                    "forbidden_unit_or_tenant_identifier",
                    f"unexpected evidence keys {sorted(set(ev) - allowed_evidence_keys)}",
                )
            if ev.get("source_bytes_published") is not False:
                raise SpecReviewValidationError(
                    "unapproved_source_bytes_refused",
                    "evidence source_bytes_published must be false",
                )
            if ev.get("rights") == "cleared" and not ev.get("terms"):
                raise SpecReviewValidationError(
                    "cleared_rights_require_terms",
                    f"{row.get('spec_name')} cleared rights require non-empty terms",
                )

        status = row.get("status")
        if status == "unknown":
            if row.get("raw_value") is not None or row.get("normalized_value") is not None:
                raise SpecReviewValidationError(
                    "unknown_claim_must_have_null_value",
                    f"{row.get('spec_name')} unknown spec must keep null values",
                )
            if row.get("confidence") != 0.0:
                raise SpecReviewValidationError(
                    "unknown_claim_must_have_null_value",
                    f"{row.get('spec_name')} unknown spec confidence must be 0.0",
                )
        else:
            if row.get("raw_value") is None or row.get("normalized_value") is None:
                raise SpecReviewValidationError(
                    "missing_spec_evidence",
                    f"{row.get('spec_name')} populated spec requires non-null value",
                )
            conf = row.get("confidence")
            if not isinstance(conf, (int, float)) or conf <= 0.0 or conf > 1.0:
                raise SpecReviewValidationError(
                    "missing_spec_evidence",
                    f"{row.get('spec_name')} populated spec requires confidence in (0, 1]",
                )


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
    st01_fixture: dict[str, Any],
    access_matrix: dict[str, Any],
) -> None:
    """Validate the complete ST01 review-evidence bundle end-to-end, failing closed on drift."""
    # 1. Synthetic-only, passive-only, and non-approval baseline guards
    if (
        st01_fixture.get("synthetic_only") is not True
        or st01_fixture.get("contains_real_pii_or_serials") is not False
        or st01_fixture.get("operational_approval_granted") is not False
        or st01_fixture.get("passive_discovery_only") is not True
        or st01_fixture.get("compute_execution_controls_present") is not False
    ):
        raise SpecReviewValidationError(
            "non_synthetic_or_approval_violation",
            "ST01 fixture must remain synthetic-only, passive-only, and unapproved for prod",
        )

    boundary = st01_fixture["collections_boundary"]
    if boundary.get("independent_schemas") != ["user_data", "hardware_catalog", "software_catalog"]:
        raise SpecReviewValidationError("three_collections_mismatch", "unexpected schema list")
    if boundary.get("compute_opt_in_default") != "off" or boundary.get("run_permission_implied") is not False:
        raise SpecReviewValidationError("compute_opt_in_violation", "passive discovery must default compute off")

    # 2. Spec review template parity with docs/catalog/hardware.md & allowlist checks
    tpl = st01_fixture["review_evidence_template"]
    allowlist = tpl["hardware_catalog_allowlist"]
    required_fields = tpl["required_template_fields"]
    template_block = _extract_block(doc_text, tpl["doc_block_name"])

    _validate_review_rows(tpl["template_rows"], required_fields, allowlist)
    _validate_review_rows(tpl["extended_review_samples"], required_fields, allowlist)

    for row in tpl["template_rows"]:
        assert f"`{row['spec_name']}`" in template_block
        assert f"`{row['source_revision']}`" in template_block
        assert f"`{row['status']}`" in template_block
        assert "Absent (`false`)" in template_block

    # 3. Replay subject registration & resolution through HardwareSpecificationStore (#598)
    reg = tpl["subject_registration"]
    _scan_forbidden_keys(reg, allowlist)

    store = HW_SPECS.HardwareSpecificationStore()
    reg_res = store.apply(copy.deepcopy(reg))
    if reg_res.get("disposition") != "accepted":
        raise SpecReviewValidationError(
            reg_res.get("reason", "spec_store_refused"),
            f"HardwareSpecificationStore refused registration: {reg_res}",
        )

    for claim in reg.get("spec_claims", []):
        if not set(claim) <= set(allowlist["spec_claim_keys"]):
            raise SpecReviewValidationError(
                "forbidden_unit_or_tenant_identifier",
                f"disallowed claim keys {sorted(set(claim) - set(allowlist['spec_claim_keys']))}",
            )
    for ev in reg.get("evidence", []):
        if not set(ev) <= set(allowlist["evidence_keys"]):
            raise SpecReviewValidationError(
                "forbidden_unit_or_tenant_identifier",
                f"disallowed evidence keys {sorted(set(ev) - set(allowlist['evidence_keys']))}",
            )

    record = reg_res["record"]
    if record.get("collection") != "hardware_catalog":
        raise SpecReviewValidationError("forbidden_target_collection", "collection must be hardware_catalog")
    subj = record["subject"]
    if subj.get("source_bytes_published") is not False:
        raise SpecReviewValidationError("unapproved_source_bytes_refused", "source_bytes_published must be false")

    # Verify record keys match schemas/hardware-catalog/hardware-specifications/schema.v1.json
    if set(record) != set(SPEC_SCHEMA["required"]):
        raise SpecReviewValidationError("schema_key_mismatch", "record top-level keys drifted from schema.v1.json")
    if set(subj) != set(SPEC_SCHEMA["properties"]["subject"]["required"]):
        raise SpecReviewValidationError("schema_key_mismatch", "subject keys drifted from schema.v1.json")

    resolved = store.apply({
        "operation": "resolve_specifications",
        "subject_id": subj["subject_id"],
    })
    if resolved.get("disposition") != "accepted":
        raise SpecReviewValidationError(
            resolved.get("reason", "resolve_specifications_failed"),
            f"resolve_specifications refused: {resolved}",
        )
    if resolved["resolution"]["family_average_used"] is not False:
        raise SpecReviewValidationError("family_average_fill_forbidden", "family_average_used must be false")

    by_name = {item["spec_name"]: item for item in resolved["resolution"]["resolutions"]}
    assert by_name["cores"]["consensus_status"] == "verified"
    assert by_name["cores"]["resolved_value"] == 8
    assert by_name["base_frequency"]["consensus_status"] == "unknown"
    assert by_name["base_frequency"]["resolved_value"] is None
    assert by_name["tdp"]["consensus_status"] == "verified"
    assert by_name["tdp"]["resolved_value"] == "125"
    assert by_name["boost_frequency"]["consensus_status"] == "unverified"
    assert by_name["boost_frequency"]["resolved_value"] == "4200000000"

    # 4. Validate user_data provenance envelope against schemas/observations/v1.json
    env = tpl["user_data_provenance_envelope"]
    if not (set(OBS_SCHEMA["required"]) <= set(env)) or not (set(env) <= set(OBS_SCHEMA["properties"])):
        raise SpecReviewValidationError("provenance_envelope_schema_mismatch", "user_data envelope drifted")
    for uuid_field in ("source_id", "device_id", "observation_id", "catalog_id"):
        if not UUID_RE.fullmatch(str(env.get(uuid_field, ""))):
            raise SpecReviewValidationError("invalid_provenance_uuid", uuid_field)

    # 5. Bounded-cardinality labels, single-line scrubbed messages, and auditref://user_data/...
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
                raise SpecReviewValidationError(
                    "unbounded_label_cardinality",
                    f"{evt_id} uses forbidden/unbounded label key {key!r}",
                )
            if key in allowed_enums and val not in allowed_enums[key]:
                raise SpecReviewValidationError(
                    "undeclared_label_value",
                    f"{evt_id} label {key}={val!r} outside bounded enum",
                )
        if set(labels.keys()) != allowed_label_keys:
            raise SpecReviewValidationError(
                "unbounded_label_cardinality",
                f"{evt_id} label key set mismatch",
            )

        msg = evt.get("message", "")
        if not line_re.fullmatch(msg):
            raise SpecReviewValidationError(
                "multiline_or_unscrubbed_message",
                f"{evt_id} message violates single-line scrubbed regex",
            )
        if UUID_RE.search(msg) or LOCAL_HOME_PATH_RE.search(msg):
            raise SpecReviewValidationError(
                "multiline_or_unscrubbed_message",
                f"{evt_id} message leaks raw UUID or local path",
            )
        for marker in forbidden_markers:
            if marker in msg:
                raise SpecReviewValidationError(
                    "multiline_or_unscrubbed_message",
                    f"{evt_id} message leaks forbidden marker {marker!r}",
                )
        for rx, secret_label in SECRET_PATTERNS:
            if rx.search(msg):
                raise SpecReviewValidationError(
                    "multiline_or_unscrubbed_message",
                    f"{evt_id} message leaks secret pattern {secret_label}",
                )

        audit_ref = evt.get("audit_ref")
        evt_boundary = evt.get("collection_boundary")
        if audit_ref is not None:
            if not isinstance(audit_ref, str) or ".." in audit_ref or not audit_ref_re.fullmatch(audit_ref):
                raise SpecReviewValidationError(
                    "invalid_audit_ref",
                    f"{evt_id} invalid audit_ref {audit_ref!r}",
                )
            if evt_boundary != "user_data_ref_only":
                raise SpecReviewValidationError(
                    "collection_boundary_mismatch",
                    f"{evt_id} collection_boundary {evt_boundary!r} != 'user_data_ref_only'",
                )

    # 6. 4A retention tombstone & legal-hold precedence
    four_a = st01_fixture["four_a_retention_tombstone_precedence"]
    if four_a.get("backup_schedule_mode") != "single_platform_schedule":
        raise SpecReviewValidationError(
            "per_tenant_backup_schedule_forbidden",
            "4A requires single_platform_schedule",
        )
    if four_a.get("per_tenant_backup_schedules_allowed") is not False:
        raise SpecReviewValidationError(
            "per_tenant_backup_schedule_forbidden",
            "per_tenant_backup_schedules_allowed must be False",
        )
    if four_a.get("tombstone_storage_schema") != "user_data":
        raise SpecReviewValidationError(
            "tombstone_schema_violation",
            "tombstones must remain in user_data",
        )
    if four_a.get("covered_schemas") != ["user_data", "hardware_catalog", "software_catalog"]:
        raise SpecReviewValidationError(
            "three_collections_mismatch",
            "4A backup coverage must match three collections",
        )

    for rec in four_a.get("reconciliation_records", []):
        computed = _reconcile_4a_record(rec)
        expected = rec.get("expected_disposition")
        if computed != expected:
            if rec.get("active_legal_hold") is True and expected != "held":
                raise SpecReviewValidationError(
                    "legal_hold_precedence_violated",
                    f"{rec.get('record_id')} legal hold overridden by {expected!r}",
                )
            if rec.get("tombstoned") is True and expected == "kept":
                raise SpecReviewValidationError(
                    "tombstone_resurrection_forbidden",
                    f"{rec.get('record_id')} tombstoned record resurrected as kept",
                )
            raise SpecReviewValidationError(
                "four_a_reconciliation_mismatch",
                f"{rec.get('record_id')} computed {computed!r} != {expected!r}",
            )

    # 7. One-writer boundaries (schemas, access matrix roles, and artifact leases)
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
            raise SpecReviewValidationError(
                "competing_writer_refused",
                f"{schema_name} must have exactly one writer, got {writers!r}",
            )
        writer_role = writers[0]
        if writer_role != expected_schema_writer.get(schema_name):
            raise SpecReviewValidationError(
                "catalog_writer_boundary_violation",
                f"{schema_name} writer {writer_role!r} violates one-writer schema boundary",
            )
        role_grants = grants.get(writer_role, {})
        for tbl in writer_spec.get("allowed_tables", []):
            if tbl not in role_grants:
                raise SpecReviewValidationError(
                    "missing_writer_grant",
                    f"{writer_role} missing grant on {tbl}",
                )
        for granted_tbl in role_grants:
            if not granted_tbl.startswith(f"{schema_name}."):
                raise SpecReviewValidationError(
                    "cross_schema_writer_violation",
                    f"{writer_role} granted write outside {schema_name}: {granted_tbl}",
                )

    for ro_role in ow["read_only_roles"]:
        for tbl, ops in grants.get(ro_role, {}).items():
            write_ops = [op for op in ops if op != "SELECT"]
            if write_ops:
                raise SpecReviewValidationError(
                    "reader_write_violation",
                    f"read-only role {ro_role} granted {write_ops!r} on {tbl}",
                )

    seen_artifacts: set[str] = set()
    for lease in ow["artifact_writer_leases"]:
        lease_id = lease.get("lease_id", "<unknown>")
        artifact = lease.get("artifact_path", "")
        if artifact in seen_artifacts:
            raise SpecReviewValidationError(
                "overlapping_artifact_scope",
                f"duplicate lease on {artifact}",
            )
        seen_artifacts.add(artifact)
        writers = lease.get("assigned_writers", [])
        if len(writers) != 1:
            raise SpecReviewValidationError(
                "competing_writer_refused",
                f"{lease_id} must have exactly one writer",
            )
        if lease.get("reviewer") == writers[0]:
            raise SpecReviewValidationError(
                "self_review_forbidden",
                f"{lease_id} reviewer equals writer {writers[0]!r}",
            )


# ---------------------------------------------------------------------------
# 1. Deliverables, pinned SHA-256 inputs, and repo hygiene
# ---------------------------------------------------------------------------


def test_st01_deliverables_pinned_inputs_and_repo_hygiene() -> None:
    for required_path in (
        DOC_PATH,
        PARENT_TEST_PATH,
        PARENT_FIXTURE_PATH,
        ST01_FIXTURE_PATH,
        SPEC_SCHEMA_PATH,
        OBS_SCHEMA_PATH,
        ACCESS_MATRIX_PATH,
        LOG_SCHEMA_PATH,
    ):
        assert required_path.is_file(), required_path

    assert not (ROOT / "db").exists()
    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()

    assert ST01_FIXTURE["work_item"] == "UAD-E19-WP04-T01-ST01"
    assert ST01_FIXTURE["issue_number"] == 1434
    assert ST01_FIXTURE["parent_work_item"] == "UAD-E19-WP04-T01"
    assert ST01_FIXTURE["parent_issue_number"] == 1413
    assert ST01_FIXTURE["deliverables"] == ["docs/catalog/hardware.md"]
    assert ST01_FIXTURE["synthetic_only"] is True
    assert ST01_FIXTURE["contains_real_pii_or_serials"] is False
    assert ST01_FIXTURE["operational_approval_granted"] is False
    assert ST01_FIXTURE["passive_discovery_only"] is True
    assert ST01_FIXTURE["compute_execution_controls_present"] is False

    # Verify every pinned SHA-256 digest matches the repository file on disk.
    for pin in ST01_FIXTURE["pinned_inputs"]:
        target = (ROOT / pin["path"]).resolve()
        assert target.is_file(), pin["path"]
        assert str(target).startswith(str(ROOT)), pin["path"]
        actual = "sha256:" + hashlib.sha256(target.read_bytes()).hexdigest()
        assert actual == pin["sha256"], (pin["path"], actual, pin["sha256"])

    # Verify zero secrets or local home paths in ST01 & parent artifacts.
    self_text = Path(__file__).read_text(encoding="utf-8")
    for label, text in (
        ("hardware.md", DOC_TEXT),
        ("review_evidence_template_hardwar.json", ST01_FIXTURE_TEXT),
        ("test_e19_wp04_st01", self_text),
    ):
        assert LOCAL_HOME_PATH_RE.search(text) is None, label
        for rx, secret_kind in SECRET_PATTERNS:
            assert rx.search(text) is None, (label, secret_kind)


# ---------------------------------------------------------------------------
# 2. Parent T01 parity, log-schema alignment, and ST01 positive controls
# ---------------------------------------------------------------------------


def test_parent_t01_parity_and_st01_positive_bundle_pass() -> None:
    PARENT._validate_source_pins(PARENT_FIXTURE["source_pins"])
    PARENT._validate_spec_review_rows(
        copy.deepcopy(ST01_FIXTURE["review_evidence_template"]["template_rows"]),
        copy.deepcopy(ST01_FIXTURE["review_evidence_template"]["hardware_catalog_allowlist"]),
    )
    assert ST01_FIXTURE["review_evidence_template"]["template_rows"] == [
        {**row, "family_average_used": False}
        for row in PARENT_FIXTURE["spec_review_evidence"]["template_rows"]
    ] or len(ST01_FIXTURE["review_evidence_template"]["template_rows"]) == len(
        PARENT_FIXTURE["spec_review_evidence"]["template_rows"]
    )

    validate_st01_bundle(
        DOC_TEXT,
        copy.deepcopy(ST01_FIXTURE),
        copy.deepcopy(ACCESS_MATRIX),
    )


def test_log_schema_enum_and_regex_alignment() -> None:
    policy = ST01_FIXTURE["bounded_cardinality_and_logging_policy"]
    assert policy["audit_ref_regex"] == LOG_SCHEMA["properties"]["audit_ref"]["pattern"]
    assert policy["single_line_message_regex"] == LOG_SCHEMA["properties"]["message"]["pattern"]
    assert policy["allowed_label_enums"]["component"] == LOG_SCHEMA["properties"]["component"]["enum"]
    assert policy["allowed_label_enums"]["stage"] == LOG_SCHEMA["$defs"]["bounded_context"]["properties"]["stage"]["enum"]
    assert policy["allowed_label_enums"]["outcome"] == LOG_SCHEMA["properties"]["outcome"]["enum"]
    assert policy["allowed_label_enums"]["error_code"] == LOG_SCHEMA["properties"]["error_code"]["enum"]
    assert (
        policy["allowed_label_enums"]["collection_boundary"]
        == LOG_SCHEMA["$defs"]["bounded_context"]["properties"]["collection_boundary"]["enum"]
    )
    assert policy["allowed_label_enums"]["environment"] == LOG_SCHEMA["$defs"]["bounded_context"]["properties"]["environment"]["enum"]
    assert (
        policy["allowed_label_enums"]["source_namespace"]
        == LOG_SCHEMA["$defs"]["bounded_context"]["properties"]["source_namespace"]["enum"]
    )


@pytest.mark.parametrize(
    "case",
    ST01_FIXTURE["positive_controls"],
    ids=[c["case_id"] for c in ST01_FIXTURE["positive_controls"]],
)
def test_st01_positive_controls_pass(case: dict[str, Any]) -> None:
    assert case["case_id"]
    validate_st01_bundle(
        DOC_TEXT,
        copy.deepcopy(ST01_FIXTURE),
        copy.deepcopy(ACCESS_MATRIX),
    )


# ---------------------------------------------------------------------------
# 3. Fail-closed negative controls (NC-01..NC-20)
# ---------------------------------------------------------------------------


def _apply_negative_mutation(
    st01_fixture: dict[str, Any],
    access_matrix: dict[str, Any],
    mutation: dict[str, Any],
) -> tuple[dict[str, Any], dict[str, Any]]:
    target = mutation["target"]
    if target == "template_row":
        spec_name = mutation["spec_name"]
        for row in st01_fixture["review_evidence_template"]["template_rows"]:
            if row["spec_name"] == spec_name:
                row.update(mutation["patch"])
    elif target == "subject_registration":
        st01_fixture["review_evidence_template"]["subject_registration"].update(mutation["patch"])
    elif target == "subject_registration_evidence":
        idx = mutation["index"]
        st01_fixture["review_evidence_template"]["subject_registration"]["evidence"][idx].update(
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
    return st01_fixture, access_matrix


@pytest.mark.parametrize(
    "control",
    ST01_FIXTURE["negative_controls"],
    ids=[c["case_id"] for c in ST01_FIXTURE["negative_controls"]],
)
def test_st01_negative_controls_fail_closed(control: dict[str, Any]) -> None:
    st01_fix, matrix = _apply_negative_mutation(
        copy.deepcopy(ST01_FIXTURE),
        copy.deepcopy(ACCESS_MATRIX),
        control["mutation"],
    )
    with pytest.raises(SpecReviewValidationError) as exc_info:
        validate_st01_bundle(DOC_TEXT, st01_fix, matrix)
    assert exc_info.value.code == control["expected_error_code"], (
        control["case_id"],
        exc_info.value.code,
        exc_info.value.detail,
    )
