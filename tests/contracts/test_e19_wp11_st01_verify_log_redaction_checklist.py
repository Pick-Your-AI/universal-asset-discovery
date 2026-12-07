"""Offline stdlib-only ST01 contract tests for UAD-E19-WP11-T01-ST01 (#1441).

Verifies the log redaction checklist and sample log output in
``docs/runbooks/operate.md`` and
``tests/fixtures/operations/e19-wp11-operate-tabletop.json`` against
``tests/fixtures/architecture/e19-wp11-st01/verify_log_redaction_checklist.json``
and the parent T01 verifier (``tests/contracts/e19_wp11_write_inventory_freshness_recove.py``):

  - Sample log output verification for redacted device IDs (scoped
    ``corr:<scope>:<hex>``, zero bare UUIDs or ``device_id``/``device_uuid``
    keys) and omitted raw payloads (zero ``raw_value``/``raw_payload``/``raw_body``,
    opaque ``auditref://user_data/...`` pointers only).
  - Canary-secret and internal-evidence-scope redaction checks over all fenced
    code snippets in ``docs/runbooks/operate.md`` plus parity against the
    ``log-redaction-checklist`` markdown table.
  - End-to-end exercise of ``ops/observability/e17_wp13_emit_bounded_structured_operations_logs.py``
    (``scrub_message``, ``derive_scoped_correlation_id``,
    ``RestrictedLineageStore``, ``validate_log_entry``) confirming unit facts
    remain inside ``user_data``.
  - Bounded-cardinality labels (closed enum sets aligned with
    ``ops/observability/log-schema.json``; zero unbounded unit/tenant/device
    keys) and single-line scrubbed messages (``<= 256`` chars, no newlines/UUIDs).
  - Restricted lineage isolation via opaque ``auditref://user_data/...`` tokens
    with ``collection_boundary == "user_data_ref_only"``.
  - 4A retention tombstone and legal-hold precedence on a single platform
    backup schedule (``legal_hold > tombstone > expired_ttl > kept``).
  - One-writer boundaries across ``user_data``, ``hardware_catalog``, and
    ``software_catalog`` pinned to ``database/architecture/storage/access_matrix.json``,
    plus single-writer artifact leases with independent reviewers.
  - Fail-closed negative controls (``NC-01``..``NC-20``).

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

DOC_PATH = ROOT / "docs" / "runbooks" / "operate.md"
PARENT_FIXTURE_PATH = ROOT / "tests" / "fixtures" / "operations" / "e19-wp11-operate-tabletop.json"
PARENT_VERIFIER_PATH = ROOT / "tests" / "contracts" / "e19_wp11_write_inventory_freshness_recove.py"
ST01_FIXTURE_PATH = (
    ROOT
    / "tests"
    / "fixtures"
    / "architecture"
    / "e19-wp11-st01"
    / "verify_log_redaction_checklist.json"
)
OPS_LOG_MOD_PATH = (
    ROOT / "ops" / "observability" / "e17_wp13_emit_bounded_structured_operations_logs.py"
)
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
    (re.compile(r"AIza[0-9A-Za-z_-]{20,}"), "google_api_key"),
    (re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"), "jwt"),
)
REQUIRED_COLLECTIONS = ("user_data", "hardware_catalog", "software_catalog")
SYNTHETIC_HMAC_KEY = b"synthetic-e19-wp11-st01-hmac-key-32b"


def _load_module(mod_name: str, path: Path) -> Any:
    """Load a Python module with a unique sys.modules key registered before exec_module."""
    existing = sys.modules.get(mod_name)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(mod_name, path)
    assert spec is not None and spec.loader is not None, path
    mod = importlib.util.module_from_spec(spec)
    sys.modules[mod_name] = mod
    spec.loader.exec_module(mod)
    return mod


PARENT = _load_module("uad_e19_wp11_st01_parent_verifier", PARENT_VERIFIER_PATH)
OPS_LOGS = _load_module("uad_e19_wp11_st01_ops_logs", OPS_LOG_MOD_PATH)

DOC_TEXT = DOC_PATH.read_text(encoding="utf-8")
PARENT_FIXTURE = json.loads(PARENT_FIXTURE_PATH.read_text(encoding="utf-8"))
ST01_FIXTURE_TEXT = ST01_FIXTURE_PATH.read_text(encoding="utf-8")
ST01_FIXTURE = json.loads(ST01_FIXTURE_TEXT)
LOG_SCHEMA = json.loads(LOG_SCHEMA_PATH.read_text(encoding="utf-8"))
ACCESS_MATRIX = json.loads(ACCESS_MATRIX_PATH.read_text(encoding="utf-8"))


class LogRedactionChecklistError(ValueError):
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
    """Validate the ST01 log redaction checklist bundle end-to-end, failing closed."""
    # 1. Synthetic-only and passive-only baseline guards
    if (
        st01_fixture.get("synthetic_only") is not True
        or st01_fixture.get("contains_real_pii_or_serials") is not False
        or st01_fixture.get("operational_approval_granted") is not False
        or st01_fixture.get("passive_discovery_only") is not True
        or st01_fixture.get("compute_opt_in_required") is not True
    ):
        raise LogRedactionChecklistError(
            "non_synthetic_or_approval_violation",
            "ST01 fixture must remain synthetic-only, passive-only, and unapproved for prod",
        )

    contract = st01_fixture["log_redaction_checklist_contract"]
    if tuple(contract.get("three_collections", ())) != REQUIRED_COLLECTIONS:
        raise LogRedactionChecklistError(
            "three_collections_mismatch",
            f"unexpected collections {contract.get('three_collections')!r}",
        )

    # 2. Parent doc parity (6 normative tables + embedded sample JSON log entries)
    doc_errors = PARENT.verify_doc_parity(doc_text, parent_fixture)
    if doc_errors:
        first = doc_errors[0]
        code = first.split(":", 1)[0]
        raise LogRedactionChecklistError(code, first)

    checklist_rows = PARENT.parse_markdown_table(doc_text, "log-redaction-checklist")
    actual_checklist_ids = [row["Check ID"] for row in checklist_rows]
    if actual_checklist_ids != contract["expected_checklist_ids"]:
        raise LogRedactionChecklistError(
            "doc_table_mismatch",
            f"checklist IDs {actual_checklist_ids!r} != {contract['expected_checklist_ids']!r}",
        )

    # 3. Canary-secret and internal-evidence-scope scan on guide snippets
    canary_markers = tuple(contract["canary_forbidden_markers"])
    snippet_errors = PARENT.scan_guide_snippets_for_redaction(
        doc_text,
        canary_markers,
        log_schema=LOG_SCHEMA,
    )
    if snippet_errors:
        first = snippet_errors[0]
        code = first.split(":", 1)[0]
        raise LogRedactionChecklistError(code, first)

    # 4. Sample log output checks: redacted device IDs, omitted raw payloads, schema validity
    policy = st01_fixture["bounded_cardinality_and_logging_policy"]
    audit_ref_re = re.compile(policy["audit_ref_regex"])
    corr_id_re = re.compile(policy["correlation_id_regex"])
    line_re = re.compile(policy["single_line_message_regex"])

    sample_logs = contract["sample_log_outputs"]
    if len(sample_logs) != contract["expected_doc_json_example_count"]:
        raise LogRedactionChecklistError(
            "sample_log_count_mismatch",
            f"expected {contract['expected_doc_json_example_count']} sample logs, got {len(sample_logs)}",
        )

    for idx, entry in enumerate(sample_logs):
        res = OPS_LOGS.validate_log_entry(
            entry,
            schema=LOG_SCHEMA,
            extra_forbidden_markers=canary_markers,
        )
        if not res.valid:
            raise LogRedactionChecklistError(
                "redaction_violation",
                f"sample_log_outputs[{idx}] failed schema/redaction validation: {res.issues}",
            )
        corr_id = entry.get("correlation_id", "")
        if not corr_id_re.fullmatch(corr_id) or UUID_RE.search(corr_id):
            raise LogRedactionChecklistError(
                "redaction_violation",
                f"sample_log_outputs[{idx}] correlation_id leaked raw UUID or invalid pattern",
            )
        audit_ref = entry.get("audit_ref")
        if audit_ref is not None:
            if not isinstance(audit_ref, str) or ".." in audit_ref or not audit_ref_re.fullmatch(audit_ref):
                raise LogRedactionChecklistError(
                    "invalid_audit_ref",
                    f"sample_log_outputs[{idx}] invalid audit_ref {audit_ref!r}",
                )
            boundary = entry.get("bounded_context", {}).get("collection_boundary")
            if boundary != "user_data_ref_only":
                raise LogRedactionChecklistError(
                    "collection_boundary_mismatch",
                    f"sample_log_outputs[{idx}] collection_boundary {boundary!r} != 'user_data_ref_only'",
                )

    # 5. Bounded-cardinality labels, single-line scrubbed messages, and auditref://user_data/...
    allowed_label_keys = set(policy["allowed_label_keys"])
    forbidden_unbounded = set(policy["forbidden_unbounded_keys"])
    allowed_enums = {k: set(v) for k, v in policy["allowed_label_enums"].items()}
    forbidden_markers = tuple(policy["synthetic_forbidden_markers"])

    for evt in policy["positive_inspection_events"]:
        evt_id = evt.get("event_id", "<unknown>")
        labels = evt.get("labels", {})
        for key, val in labels.items():
            if key in forbidden_unbounded or key not in allowed_label_keys:
                raise LogRedactionChecklistError(
                    "unbounded_label_cardinality",
                    f"{evt_id} uses forbidden/unbounded label key {key!r}",
                )
            if key in allowed_enums and val not in allowed_enums[key]:
                raise LogRedactionChecklistError(
                    "undeclared_label_value",
                    f"{evt_id} label {key}={val!r} outside bounded enum",
                )
        if set(labels.keys()) != allowed_label_keys:
            raise LogRedactionChecklistError(
                "unbounded_label_cardinality",
                f"{evt_id} label key set mismatch",
            )

        msg = evt.get("message", "")
        if not line_re.fullmatch(msg):
            raise LogRedactionChecklistError(
                "multiline_or_unscrubbed_message",
                f"{evt_id} message violates single-line scrubbed regex",
            )
        if UUID_RE.search(msg) or LOCAL_HOME_PATH_RE.search(msg):
            raise LogRedactionChecklistError(
                "multiline_or_unscrubbed_message",
                f"{evt_id} message leaks raw UUID or local path",
            )
        for marker in forbidden_markers:
            if marker in msg:
                raise LogRedactionChecklistError(
                    "multiline_or_unscrubbed_message",
                    f"{evt_id} message leaks forbidden marker {marker!r}",
                )
        for rx, secret_label in SECRET_PATTERNS:
            if rx.search(msg):
                raise LogRedactionChecklistError(
                    "multiline_or_unscrubbed_message",
                    f"{evt_id} message leaks secret pattern {secret_label}",
                )

        corr_id = evt.get("correlation_id", "")
        if not isinstance(corr_id, str) or not corr_id_re.fullmatch(corr_id):
            raise LogRedactionChecklistError(
                "redaction_violation",
                f"{evt_id} invalid correlation_id {corr_id!r}",
            )

        audit_ref = evt.get("audit_ref")
        boundary = evt.get("collection_boundary")
        if audit_ref is not None:
            if (
                not isinstance(audit_ref, str)
                or ".." in audit_ref
                or not audit_ref_re.fullmatch(audit_ref)
            ):
                raise LogRedactionChecklistError(
                    "invalid_audit_ref",
                    f"{evt_id} invalid audit_ref {audit_ref!r}",
                )
            if boundary != "user_data_ref_only":
                raise LogRedactionChecklistError(
                    "collection_boundary_mismatch",
                    f"{evt_id} collection_boundary {boundary!r} != 'user_data_ref_only'",
                )

    # 6. 4A retention tombstone & legal-hold precedence
    four_a = st01_fixture["four_a_retention_tombstone_precedence"]
    if four_a.get("backup_schedule_mode") != "single_platform_schedule":
        raise LogRedactionChecklistError(
            "per_tenant_backup_schedule_forbidden",
            "4A requires single_platform_schedule",
        )
    if four_a.get("per_tenant_backup_schedules_allowed") is not False:
        raise LogRedactionChecklistError(
            "per_tenant_backup_schedule_forbidden",
            "per_tenant_backup_schedules_allowed must be False",
        )
    if four_a.get("tombstone_storage_schema") != "user_data":
        raise LogRedactionChecklistError(
            "tombstone_schema_violation",
            "tombstones must remain in user_data",
        )
    if tuple(four_a.get("covered_schemas", ())) != REQUIRED_COLLECTIONS:
        raise LogRedactionChecklistError(
            "three_collections_mismatch",
            "4A backup coverage must match three collections",
        )

    for rec in four_a.get("reconciliation_records", []):
        computed = _reconcile_4a_record(rec)
        expected = rec.get("expected_disposition")
        if computed != expected:
            if rec.get("active_legal_hold") is True and expected != "held":
                raise LogRedactionChecklistError(
                    "legal_hold_precedence_violated",
                    f"{rec.get('record_id')} legal hold overridden by {expected!r}",
                )
            if rec.get("tombstoned") is True and expected == "kept":
                raise LogRedactionChecklistError(
                    "tombstone_resurrection_forbidden",
                    f"{rec.get('record_id')} tombstoned record resurrected as kept",
                )
            raise LogRedactionChecklistError(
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
            raise LogRedactionChecklistError(
                "competing_writer_refused",
                f"{schema_name} must have exactly one writer, got {writers!r}",
            )
        writer_role = writers[0]
        if writer_role != expected_schema_writer.get(schema_name):
            raise LogRedactionChecklistError(
                "catalog_writer_boundary_violation",
                f"{schema_name} writer {writer_role!r} violates one-writer schema boundary",
            )
        role_grants = grants.get(writer_role, {})
        for tbl in writer_spec.get("allowed_tables", []):
            if tbl not in role_grants:
                raise LogRedactionChecklistError(
                    "missing_writer_grant",
                    f"{writer_role} missing grant on {tbl}",
                )
        for granted_tbl in role_grants:
            if not granted_tbl.startswith(f"{schema_name}."):
                raise LogRedactionChecklistError(
                    "cross_schema_writer_violation",
                    f"{writer_role} granted write outside {schema_name}: {granted_tbl}",
                )

    for ro_role in ow["read_only_roles"]:
        for tbl, ops in grants.get(ro_role, {}).items():
            write_ops = [op for op in ops if op != "SELECT"]
            if write_ops:
                raise LogRedactionChecklistError(
                    "reader_write_violation",
                    f"read-only role {ro_role} granted {write_ops!r} on {tbl}",
                )

    seen_artifacts: set[str] = set()
    for lease in ow["artifact_writer_leases"]:
        lease_id = lease.get("lease_id", "<unknown>")
        artifact = lease.get("artifact_path", "")
        if artifact in seen_artifacts:
            raise LogRedactionChecklistError(
                "overlapping_artifact_scope",
                f"duplicate lease on {artifact}",
            )
        seen_artifacts.add(artifact)
        writers = lease.get("assigned_writers", [])
        if len(writers) != 1:
            raise LogRedactionChecklistError(
                "competing_writer_refused",
                f"{lease_id} must have exactly one writer",
            )
        if lease.get("reviewer") == writers[0]:
            raise LogRedactionChecklistError(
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
    assert OPS_LOG_MOD_PATH.is_file(), OPS_LOG_MOD_PATH
    assert LOG_SCHEMA_PATH.is_file(), LOG_SCHEMA_PATH
    assert ACCESS_MATRIX_PATH.is_file(), ACCESS_MATRIX_PATH

    assert not (ROOT / "db").exists()
    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()
    assert not (ROOT / "tests" / "fixtures" / "architecture" / "e19-wp11-st01" / "__init__.py").exists()

    assert ST01_FIXTURE["work_item"] == "UAD-E19-WP11-T01-ST01"
    assert ST01_FIXTURE["issue_number"] == 1441
    assert ST01_FIXTURE["parent_work_item"] == "UAD-E19-WP11-T01"
    assert ST01_FIXTURE["parent_issue_number"] == 1420
    assert ST01_FIXTURE["deliverables"] == ["docs/runbooks/operate.md"]
    assert ST01_FIXTURE["synthetic_only"] is True
    assert ST01_FIXTURE["contains_real_pii_or_serials"] is False
    assert ST01_FIXTURE["operational_approval_granted"] is False
    assert ST01_FIXTURE["passive_discovery_only"] is True
    assert ST01_FIXTURE["compute_opt_in_required"] is True

    for pin in ST01_FIXTURE["pinned_inputs"]:
        target = (ROOT / pin["path"]).resolve()
        assert target.is_file(), pin["path"]
        assert str(target).startswith(str(ROOT)), pin["path"]
        actual = "sha256:" + hashlib.sha256(target.read_bytes()).hexdigest()
        assert actual == pin["sha256"], (pin["path"], actual, pin["sha256"])

    self_text = Path(__file__).read_text(encoding="utf-8")
    for label, text in (
        ("operate.md", DOC_TEXT),
        ("verify_log_redaction_checklist.json", ST01_FIXTURE_TEXT),
        ("test_e19_wp11_st01_verify_log_redaction_checklist.py", self_text),
    ):
        assert LOCAL_HOME_PATH_RE.search(text) is None, label
        for rx, secret_kind in SECRET_PATTERNS:
            assert rx.search(text) is None, (label, secret_kind)


# ---------------------------------------------------------------------------
# 2. Parent T01 verifier parity & ST01 positive controls
# ---------------------------------------------------------------------------


def test_parent_t01_verifier_and_st01_positive_bundle_pass() -> None:
    parent_result = PARENT.verify_all(ROOT)
    assert parent_result["valid"] is True, parent_result["violations"]
    assert len(parent_result["tabletop_results"]) == 3

    validate_st01_bundle(
        DOC_TEXT,
        copy.deepcopy(PARENT_FIXTURE),
        copy.deepcopy(ST01_FIXTURE),
        copy.deepcopy(ACCESS_MATRIX),
    )


def test_log_schema_regex_and_enum_alignment() -> None:
    policy = ST01_FIXTURE["bounded_cardinality_and_logging_policy"]
    assert policy["audit_ref_regex"] == LOG_SCHEMA["properties"]["audit_ref"]["pattern"]
    assert policy["correlation_id_regex"] == LOG_SCHEMA["properties"]["correlation_id"]["pattern"]
    assert policy["single_line_message_regex"] == LOG_SCHEMA["properties"]["message"]["pattern"]
    assert policy["allowed_label_enums"]["component"] == LOG_SCHEMA["properties"]["component"]["enum"]
    assert policy["allowed_label_enums"]["outcome"] == LOG_SCHEMA["properties"]["outcome"]["enum"]
    assert policy["allowed_label_enums"]["error_code"] == LOG_SCHEMA["properties"]["error_code"]["enum"]
    assert (
        policy["allowed_label_enums"]["collection_boundary"]
        == LOG_SCHEMA["$defs"]["bounded_context"]["properties"]["collection_boundary"]["enum"]
    )
    assert (
        policy["allowed_label_enums"]["stage"]
        == LOG_SCHEMA["$defs"]["bounded_context"]["properties"]["stage"]["enum"]
    )
    assert (
        policy["allowed_label_enums"]["environment"]
        == LOG_SCHEMA["$defs"]["bounded_context"]["properties"]["environment"]["enum"]
    )
    assert (
        policy["allowed_label_enums"]["source_namespace"]
        == LOG_SCHEMA["$defs"]["bounded_context"]["properties"]["source_namespace"]["enum"]
    )


def test_st01_guide_snippets_and_sample_logs_fit_internal_evidence_scope() -> None:
    canary_markers = tuple(ST01_FIXTURE["log_redaction_checklist_contract"]["canary_forbidden_markers"])
    assert PARENT.scan_guide_snippets_for_redaction(
        DOC_TEXT, canary_markers, log_schema=LOG_SCHEMA
    ) == []

    # Verify every JSON block in docs/runbooks/operate.md matches the ST01 sample_log_outputs
    doc_json_blocks = [
        json.loads(body)
        for lang, body in PARENT.extract_fenced_blocks(DOC_TEXT)
        if lang == "json"
    ]
    assert doc_json_blocks == ST01_FIXTURE["log_redaction_checklist_contract"]["sample_log_outputs"]

    # Negative guide-snippet checks (constructed dynamically to keep source clean)
    split_local_path = "  # /" + "Users" + "/nonexistent_operator/project/secrets.json"
    split_stripe_line = '  "message": "' + "sk_" + "live_synthetictest1234567890" + '"'
    for injected, expected_prefix in (
        (split_local_path, "local_home_path_exposed:"),
        (split_stripe_line, "canary_secret_detected:"),
        ('  "device_id": "00000000-0000-4000-8000-000000002441"', "redaction_violation:"),
        ('  "raw_payload": {"xml": "<host_info/>"}', "redaction_violation:"),
    ):
        mutated = DOC_TEXT.replace(
            '"message": "passive worker heartbeat stale beyond 3600s threshold; worker fenced without payload dump"',
            injected.strip().rstrip(","),
        )
        violations = PARENT.scan_guide_snippets_for_redaction(
            mutated, canary_markers, log_schema=LOG_SCHEMA
        )
        assert any(v.startswith(expected_prefix) for v in violations), (injected, violations)


@pytest.mark.parametrize(
    "case",
    ST01_FIXTURE["log_redaction_checklist_contract"]["sample_redaction_cases"],
    ids=[c["case_id"] for c in ST01_FIXTURE["log_redaction_checklist_contract"]["sample_redaction_cases"]],
)
def test_st01_sample_redaction_cases_scrub_and_isolate_lineage(case: dict[str, Any]) -> None:
    """Exercise e17_wp13 scrubbing, correlation hashing, and RestrictedLineageStore."""
    canary_markers = tuple(ST01_FIXTURE["log_redaction_checklist_contract"]["canary_forbidden_markers"])
    lineage_store = OPS_LOGS.RestrictedLineageStore(hmac_key=SYNTHETIC_HMAC_KEY)
    audit_ref = lineage_store.record_lineage(
        record_class=case["record_class"],
        lineage_key=case["synthetic_lineage_key"],
        facts={
            "device_id": case["synthetic_device_id"],
            "raw_input_message": case["raw_input_message"],
            "catalog_id": None,
            "match_confidence": None,
            "unverified_fields": ["synthetic.raw_probe"],
        },
    )
    assert audit_ref.startswith("auditref://user_data/")

    corr_id = OPS_LOGS.derive_scoped_correlation_id(
        case["scope"],
        case["synthetic_device_id"],
        hmac_key=SYNTHETIC_HMAC_KEY,
    )
    assert corr_id.startswith(f"corr:{case['scope']}:")
    assert case["synthetic_device_id"] not in corr_id

    scrubbed, redaction_applied, truncated = OPS_LOGS.scrub_message(
        case["raw_input_message"],
        extra_forbidden_markers=canary_markers,
    )
    assert redaction_applied is True
    assert truncated is False
    for absent in case["expected_substrings_absent"]:
        assert absent not in scrubbed, (case["case_id"], absent, scrubbed)
    for present in case["expected_substrings_present"]:
        assert present in scrubbed, (case["case_id"], present, scrubbed)

    sink = OPS_LOGS.InMemorySharedOpsSink()
    entry_draft = {
        "schema_version": "1.0.0",
        "timestamp_utc": "2026-12-07T18:15:00.000000Z",
        "component": case["component"],
        "severity": case["severity"],
        "error_code": case["error_code"],
        "correlation_id": corr_id,
        "audit_ref": audit_ref,
        "outcome": case["outcome"],
        "message": scrubbed,
        "bounded_context": {
            "stage": case["stage"],
            "source_namespace": case["source_namespace"],
            "environment": case["environment"],
            "collection_boundary": case["expected_collection_boundary"],
            "passive_discovery_only": True,
            "compute_opt_in_granted": False,
            "unverified_fields_preserved": True,
            "sink_status": "active",
            "redaction_applied": True,
            "truncated": False,
            "byte_size": 1,
        },
    }
    byte_size = len(json.dumps(entry_draft, separators=(",", ":"), sort_keys=True).encode("utf-8"))
    entry_draft["bounded_context"]["byte_size"] = byte_size
    entry_draft["bounded_context"]["byte_size"] = len(
        json.dumps(entry_draft, separators=(",", ":"), sort_keys=True).encode("utf-8")
    )

    val_res = OPS_LOGS.validate_log_entry(
        entry_draft,
        schema=LOG_SCHEMA,
        extra_forbidden_markers=canary_markers,
    )
    assert val_res.valid is True, val_res.issues
    sink.write(entry_draft)
    assert len(sink.entries) == 1
    assert lineage_store.get_for_authorized_operator(audit_ref) is not None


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
    if target == "sample_log_field":
        idx = int(mutation["index"])
        st01_fixture["log_redaction_checklist_contract"]["sample_log_outputs"][idx].update(
            mutation["patch"]
        )
    elif target == "doc_snippet_append":
        doc_text = doc_text + str(mutation["snippet"])
    elif target == "doc_table_replace":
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
    elif target == "event_message_repeat":
        evt_id = mutation["event_id"]
        for evt in st01_fixture["bounded_cardinality_and_logging_policy"]["positive_inspection_events"]:
            if evt["event_id"] == evt_id:
                evt["message"] = str(mutation["char"]) * int(mutation["length"])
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
    with pytest.raises(LogRedactionChecklistError) as exc_info:
        validate_st01_bundle(doc_text, parent_fix, st01_fix, matrix)
    assert exc_info.value.code == control["expected_error_code"], (
        control["case_id"],
        exc_info.value.code,
        exc_info.value.detail,
    )
