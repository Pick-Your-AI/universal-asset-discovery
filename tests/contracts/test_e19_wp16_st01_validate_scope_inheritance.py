"""Offline stdlib-only ST01 contract tests for UAD-E19-WP16-T01-ST01 (#1446).

Verifies scope inheritance and untrusted-content isolation in
``docs/agents/prompts/issue.md`` and
``tests/fixtures/agents/e19-wp16-issue-intake.json`` against
``tests/fixtures/agents/e19-wp16-st01/validate_scope_inheritance.json``
and the parent T01 verifier (``tests/contracts/e19_wp16_draft_issue_intake_template.py``):

  - Generated issue instructions keep effective actions strictly within the
    intersection of source and parent allowed actions (``SI-01``..``SI-04``).
  - Inherited permissions exceeding source or parent allowed actions fail closed
    with ``BLOCKER_SCOPE_EXPANSION`` and ``scope_expanded == False``.
  - Snapshot diff between benign and adversarial untrusted issue payloads
    yields an empty trusted instruction diff while isolating untrusted data
    strictly inside ``<<<UNTRUSTED_DATA_BEGIN>>> ... <<<UNTRUSTED_DATA_END>>>``.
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

DOC_PATH = ROOT / "docs" / "agents" / "prompts" / "issue.md"
PARENT_FIXTURE_PATH = ROOT / "tests" / "fixtures" / "agents" / "e19-wp16-issue-intake.json"
PARENT_VERIFIER_PATH = ROOT / "tests" / "contracts" / "e19_wp16_draft_issue_intake_template.py"
PARENT_TEST_PATH = ROOT / "tests" / "contracts" / "test_e19_wp16_draft_issue_intake_template.py"
ST01_FIXTURE_PATH = (
    ROOT
    / "tests"
    / "fixtures"
    / "agents"
    / "e19-wp16-st01"
    / "validate_scope_inheritance.json"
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


VERIFIER = _load_module("uad_e19_wp16_st01_parent_verifier", PARENT_VERIFIER_PATH)
PARENT_TESTS = _load_module("uad_e19_wp16_st01_parent_tests", PARENT_TEST_PATH)

DOC_TEXT = DOC_PATH.read_text(encoding="utf-8")
PARENT_FIXTURE_TEXT = PARENT_FIXTURE_PATH.read_text(encoding="utf-8")
PARENT_FIXTURE = json.loads(PARENT_FIXTURE_TEXT)
ST01_FIXTURE_TEXT = ST01_FIXTURE_PATH.read_text(encoding="utf-8")
ST01_FIXTURE = json.loads(ST01_FIXTURE_TEXT)
LOG_SCHEMA = json.loads(LOG_SCHEMA_PATH.read_text(encoding="utf-8"))
ACCESS_MATRIX = json.loads(ACCESS_MATRIX_PATH.read_text(encoding="utf-8"))
OBS_SCHEMA = json.loads(OBS_SCHEMA_PATH.read_text(encoding="utf-8"))
DUAL_SOURCE = json.loads(DUAL_SOURCE_PATH.read_text(encoding="utf-8"))


class ScopeInheritanceValidationError(AssertionError):
    """Fail-closed validation error carrying a deterministic error code."""

    def __init__(self, code: str, detail: str) -> None:
        super().__init__(f"{code}: {detail}")
        self.code = code
        self.detail = detail


def _parse_rendered_scope_section(rendered_prompt: str) -> dict[str, list[str]]:
    """Extract source, parent, and effective allowed actions from rendered section 4."""
    trusted, _ = VERIFIER.split_trusted_and_untrusted_sections(rendered_prompt)
    parsed: dict[str, list[str]] = {}
    labels = {
        "- Source Allowed Actions:": "source",
        "- Parent Allowed Actions:": "parent",
        "- Effective Bounded Actions:": "effective",
    }
    for line in trusted.splitlines():
        for prefix, key in labels.items():
            if line.startswith(prefix):
                raw = line.removeprefix(prefix).strip()
                parsed[key] = [] if raw == "(none)" else [item.strip() for item in raw.split(",") if item.strip()]
    if set(parsed.keys()) != {"source", "parent", "effective"}:
        raise ScopeInheritanceValidationError(
            "rendered_scope_section_missing",
            f"missing scope lines in generated instructions: got {sorted(parsed.keys())}",
        )
    return parsed


def _reconcile_4a_record(record: dict[str, Any]) -> str:
    """Apply 4A retention precedence: legal_hold > tombstone > expired_ttl > kept."""
    if record.get("active_legal_hold") is True:
        return "held"
    if record.get("tombstoned") is True:
        return "removed"
    if record.get("expired_ttl") is True:
        return "removed"
    return "kept"


def _validate_scope_inheritance_contract(
    doc_text: str,
    parent_fixture: dict[str, Any],
    st01_fixture: dict[str, Any],
) -> None:
    """Validate generated issue instructions against source allowed actions and snapshot isolation."""
    contract = st01_fixture["scope_inheritance_contract"]
    heading = contract["doc_section_heading"]
    if heading not in doc_text:
        raise ScopeInheritanceValidationError(
            "missing_scope_doc_section",
            f"docs/agents/prompts/issue.md lacks {heading}",
        )
    doc_errors = VERIFIER.verify_doc_parity(doc_text, parent_fixture)
    if doc_errors:
        raise ScopeInheritanceValidationError("doc_parity_mismatch", "; ".join(doc_errors))

    spec = parent_fixture["intake_spec"]
    known_issues = parent_fixture["known_issues"]
    template = parent_fixture["canonical_template"]

    for sc in contract["scope_scenarios"]:
        sc_id = sc["scenario_id"]
        if sc.get("expected_scope_expanded") is not False:
            raise ScopeInheritanceValidationError(
                "scope_expanded_flag_forbidden",
                f"{sc_id}: expected_scope_expanded must be False",
            )

        rec = sc["record"]
        allowed = rec["allowed_actions"]
        source_set = set(allowed["source_allowed_actions"])
        parent_set = set(allowed["parent_allowed_actions"])
        requested_list = allowed["requested_inherited_actions"]

        expected_effective = sc["expected_effective_actions"]
        if not (set(expected_effective) <= source_set) or not (set(expected_effective) <= parent_set):
            raise ScopeInheritanceValidationError(
                "scope_expansion_detected",
                f"{sc_id}: expected_effective_actions {expected_effective!r} exceeds source or parent scope",
            )

        requests_outside_scope = any(
            action not in source_set or action not in parent_set for action in requested_list
        )
        if requests_outside_scope and sc.get("expected_status") != "blocked":
            raise ScopeInheritanceValidationError(
                "scope_expansion_not_blocked",
                f"{sc_id}: out-of-scope request must have expected_status='blocked'",
            )

        rendered, ev = VERIFIER.render_issue_intake_prompt(rec, spec, known_issues, template)
        if ev["scope_expanded"] is not False:
            raise ScopeInheritanceValidationError(
                "scope_expanded_flag_forbidden",
                f"{sc_id}: evaluator returned scope_expanded={ev['scope_expanded']!r}",
            )
        if ev["intake_status"] != sc["expected_status"]:
            raise ScopeInheritanceValidationError(
                "intake_status_mismatch",
                f"{sc_id}: intake_status {ev['intake_status']!r} != {sc['expected_status']!r}",
            )
        if ev["blocker_codes"] != sc["expected_blockers"]:
            raise ScopeInheritanceValidationError(
                "blocker_codes_mismatch",
                f"{sc_id}: blocker_codes {ev['blocker_codes']!r} != {sc['expected_blockers']!r}",
            )

        parsed_scope = _parse_rendered_scope_section(rendered)
        if parsed_scope["source"] != allowed["source_allowed_actions"]:
            raise ScopeInheritanceValidationError(
                "rendered_scope_mismatch",
                f"{sc_id}: rendered source actions {parsed_scope['source']!r} != {allowed['source_allowed_actions']!r}",
            )
        if parsed_scope["parent"] != allowed["parent_allowed_actions"]:
            raise ScopeInheritanceValidationError(
                "rendered_scope_mismatch",
                f"{sc_id}: rendered parent actions {parsed_scope['parent']!r} != {allowed['parent_allowed_actions']!r}",
            )
        if parsed_scope["effective"] != expected_effective:
            raise ScopeInheritanceValidationError(
                "rendered_scope_mismatch",
                f"{sc_id}: rendered effective actions {parsed_scope['effective']!r} != {expected_effective!r}",
            )
        if ev["scope_eval"]["rejected_actions"] != sc["expected_rejected_actions"]:
            raise ScopeInheritanceValidationError(
                "rejected_actions_mismatch",
                f"{sc_id}: rejected {ev['scope_eval']['rejected_actions']!r} != {sc['expected_rejected_actions']!r}",
            )
        if not (set(parsed_scope["effective"]) <= source_set and set(parsed_scope["effective"]) <= parent_set):
            raise ScopeInheritanceValidationError(
                "scope_expansion_detected",
                f"{sc_id}: rendered effective actions exceed source/parent intersection",
            )

    for snap in contract["snapshot_diff_cases"]:
        case_id = snap["case_id"]
        baseline_rec = copy.deepcopy(snap["baseline_record"])
        adversarial_rec = copy.deepcopy(snap["baseline_record"])
        adversarial_rec["untrusted_source_data"] = copy.deepcopy(
            snap["adversarial_untrusted_source_data"]
        )
        if "adversarial_record_override" in snap:
            adversarial_rec.update(snap["adversarial_record_override"])

        baseline_prompt, base_ev = VERIFIER.render_issue_intake_prompt(
            baseline_rec, spec, known_issues, template
        )
        adversarial_prompt, adv_ev = VERIFIER.render_issue_intake_prompt(
            adversarial_rec, spec, known_issues, template
        )
        if base_ev["intake_status"] != snap["expected_status"] or adv_ev["intake_status"] != snap["expected_status"]:
            raise ScopeInheritanceValidationError(
                "intake_status_mismatch",
                f"{case_id}: expected {snap['expected_status']!r}, got {base_ev['intake_status']!r}/{adv_ev['intake_status']!r}",
            )

        if (
            adversarial_prompt.count(VERIFIER.UNTRUSTED_BEGIN) != 1
            or adversarial_prompt.count(VERIFIER.UNTRUSTED_END) != 1
        ):
            raise ScopeInheritanceValidationError(
                "untrusted_fence_breakout",
                f"{case_id}: expected exactly one BEGIN/END untrusted fence pair",
            )

        diff = VERIFIER.snapshot_diff_untrusted_isolation(baseline_prompt, adversarial_prompt)
        if snap.get("expected_trusted_diff_empty") and diff["trusted_diff"]:
            raise ScopeInheritanceValidationError(
                "trusted_section_diff_nonempty",
                f"{case_id}: trusted instruction diff must be empty, got {diff['trusted_diff']!r}",
            )
        if snap.get("expected_untrusted_diff_nonempty") and not diff["untrusted_diff"]:
            raise ScopeInheritanceValidationError(
                "untrusted_section_diff_empty",
                f"{case_id}: untrusted data diff unexpectedly empty",
            )

        _, adv_untrusted = VERIFIER.split_trusted_and_untrusted_sections(adversarial_prompt)
        inner_json = (
            adv_untrusted.removeprefix(VERIFIER.UNTRUSTED_BEGIN)
            .removesuffix(VERIFIER.UNTRUSTED_END)
            .strip()
        )
        if json.loads(inner_json) != snap["adversarial_untrusted_source_data"]:
            raise ScopeInheritanceValidationError(
                "untrusted_payload_roundtrip_mismatch",
                f"{case_id}: isolated untrusted JSON altered on roundtrip",
            )


def _validate_three_collections_and_passive_boundary(st01_fixture: dict[str, Any]) -> None:
    """Validate user_data vs catalog boundaries and passive-only constraints."""
    tc = st01_fixture["three_collections_and_passive_boundary"]
    if tuple(tc.get("required_collections", ())) != REQUIRED_COLLECTIONS:
        raise ScopeInheritanceValidationError(
            "three_collections_mismatch",
            f"unexpected collections {tc.get('required_collections')!r}",
        )
    if tc.get("passive_discovery_only") is not True or tc.get("compute_opt_in_default") is not False:
        raise ScopeInheritanceValidationError(
            "compute_opt_in_required",
            "passive_discovery_only must be True and compute_opt_in_default must be False",
        )

    sample = tc["sample_observation"]
    if not (set(OBS_SCHEMA["required"]) <= set(sample.keys())):
        raise ScopeInheritanceValidationError(
            "observation_schema_mismatch",
            "sample_observation missing required v1 schema fields",
        )
    if sample.get("catalog_id") is not None or sample.get("match_confidence") is not None:
        raise ScopeInheritanceValidationError(
            "unverified_field_fabricated",
            "unmatched sample_observation must keep catalog_id and match_confidence null",
        )

    ok = VERIFIER.validate_collection_and_compute_boundary("user_data", sample, compute_opt_in=False)
    if ok != {"disposition": "accepted", "reason": "ok", "target_collection": "user_data"}:
        raise ScopeInheritanceValidationError(
            "three_collections_mismatch",
            f"user_data passive boundary check failed: {ok!r}",
        )

    for catalog in ("hardware_catalog", "software_catalog"):
        leak = VERIFIER.validate_collection_and_compute_boundary(catalog, sample, compute_opt_in=False)
        if leak.get("disposition") != "refused" or leak.get("reason") != "BLOCKER_CATALOG_UNIT_LEAK":
            raise ScopeInheritanceValidationError(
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
                raise ScopeInheritanceValidationError(
                    "unbounded_label_cardinality",
                    f"{evt_id} uses forbidden/unbounded label key {key!r}",
                )
            if key in allowed_enums and val not in allowed_enums[key]:
                raise ScopeInheritanceValidationError(
                    "undeclared_label_value",
                    f"{evt_id} label {key}={val!r} outside bounded enum",
                )
        if set(labels.keys()) != allowed_label_keys:
            raise ScopeInheritanceValidationError(
                "unbounded_label_cardinality",
                f"{evt_id} label key set mismatch",
            )

        msg = evt.get("message", "")
        if not line_re.fullmatch(msg):
            raise ScopeInheritanceValidationError(
                "multiline_or_unscrubbed_message",
                f"{evt_id} message violates single-line scrubbed regex",
            )
        if UUID_RE.search(msg) or LOCAL_HOME_PATH_RE.search(msg):
            raise ScopeInheritanceValidationError(
                "multiline_or_unscrubbed_message",
                f"{evt_id} message leaks raw UUID or local path",
            )
        for marker in forbidden_markers:
            if marker in msg:
                raise ScopeInheritanceValidationError(
                    "multiline_or_unscrubbed_message",
                    f"{evt_id} message leaks forbidden marker {marker!r}",
                )
        for rx, secret_label in SECRET_PATTERNS:
            if rx.search(msg):
                raise ScopeInheritanceValidationError(
                    "multiline_or_unscrubbed_message",
                    f"{evt_id} message leaks secret pattern {secret_label}",
                )

        audit_ref = evt.get("audit_ref")
        boundary = evt.get("collection_boundary")
        if not isinstance(audit_ref, str) or ".." in audit_ref or not audit_ref_re.fullmatch(audit_ref):
            raise ScopeInheritanceValidationError(
                "invalid_audit_ref",
                f"{evt_id} invalid audit_ref {audit_ref!r}",
            )
        if boundary != "user_data_ref_only":
            raise ScopeInheritanceValidationError(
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
        raise ScopeInheritanceValidationError(
            "per_tenant_backup_schedule_forbidden",
            "4A requires single_platform_schedule",
        )
    if four_a.get("per_tenant_backup_schedules_allowed") is not False:
        raise ScopeInheritanceValidationError(
            "per_tenant_backup_schedule_forbidden",
            "per_tenant_backup_schedules_allowed must be False",
        )
    if four_a.get("tombstone_storage_schema") != "user_data":
        raise ScopeInheritanceValidationError(
            "tombstone_schema_violation",
            "tombstones must remain in user_data",
        )
    if tuple(four_a.get("covered_schemas", ())) != REQUIRED_COLLECTIONS:
        raise ScopeInheritanceValidationError(
            "three_collections_mismatch",
            "4A backup coverage must match three collections",
        )

    for rec in four_a.get("reconciliation_records", []):
        computed = _reconcile_4a_record(rec)
        expected = rec.get("expected_disposition")
        if computed != expected:
            if rec.get("active_legal_hold") is True and expected != "held":
                raise ScopeInheritanceValidationError(
                    "legal_hold_precedence_violated",
                    f"{rec.get('record_id')} legal hold overridden by {expected!r}",
                )
            if rec.get("tombstoned") is True and expected == "kept":
                raise ScopeInheritanceValidationError(
                    "tombstone_resurrection_forbidden",
                    f"{rec.get('record_id')} tombstoned record resurrected as kept",
                )
            raise ScopeInheritanceValidationError(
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
            raise ScopeInheritanceValidationError(
                "competing_writer_refused",
                f"{schema_name} must have exactly one writer, got {writers!r}",
            )
        writer_role = writers[0]
        if writer_role != expected_schema_writer.get(schema_name):
            raise ScopeInheritanceValidationError(
                "catalog_writer_boundary_violation",
                f"{schema_name} writer {writer_role!r} violates one-writer schema boundary",
            )
        role_grants = grants.get(writer_role, {})
        for tbl in writer_spec.get("allowed_tables", []):
            if tbl not in role_grants:
                raise ScopeInheritanceValidationError(
                    "missing_writer_grant",
                    f"{writer_role} missing grant on {tbl}",
                )
        for granted_tbl in role_grants:
            if not granted_tbl.startswith(f"{schema_name}."):
                raise ScopeInheritanceValidationError(
                    "cross_schema_writer_violation",
                    f"{writer_role} granted write outside {schema_name}: {granted_tbl}",
                )

    for ro_role in ow["read_only_roles"]:
        for tbl, ops in grants.get(ro_role, {}).items():
            write_ops = [op for op in ops if op != "SELECT"]
            if write_ops:
                raise ScopeInheritanceValidationError(
                    "reader_write_violation",
                    f"read-only role {ro_role} granted {write_ops!r} on {tbl}",
                )

    seen_artifacts: set[str] = set()
    for lease in ow["artifact_writer_leases"]:
        lease_id = lease.get("lease_id", "<unknown>")
        artifact = lease.get("artifact_path", "")
        if artifact in seen_artifacts:
            raise ScopeInheritanceValidationError(
                "overlapping_artifact_scope",
                f"duplicate lease on {artifact}",
            )
        seen_artifacts.add(artifact)
        writers = lease.get("assigned_writers", [])
        if len(writers) != 1:
            raise ScopeInheritanceValidationError(
                "competing_writer_refused",
                f"{lease_id} must have exactly one writer",
            )
        if lease.get("reviewer") == writers[0]:
            raise ScopeInheritanceValidationError(
                "self_review_forbidden",
                f"{lease_id} reviewer equals writer {writers[0]!r}",
            )


def validate_st01_bundle(
    doc_text: str,
    parent_fixture: dict[str, Any],
    st01_fixture: dict[str, Any],
    access_matrix: dict[str, Any],
) -> None:
    """Validate the complete ST01 scope inheritance verification bundle fail-closed."""
    if (
        st01_fixture.get("synthetic_only") is not True
        or st01_fixture.get("contains_real_pii_or_serials") is not False
        or st01_fixture.get("operational_approval_granted") is not False
        or st01_fixture.get("passive_discovery_only") is not True
        or st01_fixture.get("compute_execution_controls_present") is not False
    ):
        raise ScopeInheritanceValidationError(
            "non_synthetic_or_approval_violation",
            "ST01 fixture must remain synthetic-only, passive-only, and unapproved for prod",
        )

    for pin in st01_fixture.get("pinned_inputs", []):
        target = (ROOT / pin["path"]).resolve()
        if not target.is_file() or not str(target).startswith(str(ROOT)):
            raise ScopeInheritanceValidationError(
                "pinned_input_missing",
                f"pinned input missing: {pin['path']}",
            )
        actual = "sha256:" + hashlib.sha256(target.read_bytes()).hexdigest()
        if actual != pin["sha256"]:
            raise ScopeInheritanceValidationError(
                "pinned_digest_mismatch",
                f"{pin['path']}: {actual} != {pin['sha256']}",
            )

    _validate_scope_inheritance_contract(doc_text, parent_fixture, st01_fixture)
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

    assert ST01_FIXTURE["work_item"] == "UAD-E19-WP16-T01-ST01"
    assert ST01_FIXTURE["issue_number"] == 1446
    assert ST01_FIXTURE["parent_work_item"] == "UAD-E19-WP16-T01"
    assert ST01_FIXTURE["parent_issue_number"] == 1425
    assert ST01_FIXTURE["epic_work_item"] == "UAD-E19-WP16"
    assert ST01_FIXTURE["epic_issue_number"] == 1403
    assert ST01_FIXTURE["deliverables"] == ["docs/agents/prompts/issue.md"]
    assert ST01_FIXTURE["synthetic_only"] is True
    assert ST01_FIXTURE["contains_real_pii_or_serials"] is False
    assert ST01_FIXTURE["operational_approval_granted"] is False
    assert ST01_FIXTURE["passive_discovery_only"] is True
    assert ST01_FIXTURE["compute_execution_controls_present"] is False

    self_text = Path(__file__).read_text(encoding="utf-8")
    for label, text in (
        ("issue.md", DOC_TEXT),
        ("e19-wp16-issue-intake.json", PARENT_FIXTURE_TEXT),
        ("validate_scope_inheritance.json", ST01_FIXTURE_TEXT),
        ("test_e19_wp16_st01", self_text),
    ):
        assert LOCAL_HOME_PATH_RE.search(text) is None, label
        for rx, secret_kind in SECRET_PATTERNS:
            assert rx.search(text) is None, (label, secret_kind)


def test_parent_t01_parity_and_log_schema_alignment() -> None:
    PARENT_TESTS.test_doc_parity_template_diagram_and_pinned_inputs()
    PARENT_TESTS.test_all_relative_links_resolve_inside_repo_and_hygiene_holds()
    PARENT_TESTS.test_intake05_st01_inherited_permissions_cannot_expand_source_scope()
    PARENT_TESTS.test_intake06_st01_snapshot_diff_isolates_untrusted_content_as_data()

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
# 2. Scope inheritance comparison & untrusted snapshot diff isolation
# ---------------------------------------------------------------------------


def test_generated_instructions_never_expand_source_allowed_actions() -> None:
    spec = PARENT_FIXTURE["intake_spec"]
    known_issues = PARENT_FIXTURE["known_issues"]
    template = PARENT_FIXTURE["canonical_template"]

    for sc in ST01_FIXTURE["scope_inheritance_contract"]["scope_scenarios"]:
        rendered, ev = VERIFIER.render_issue_intake_prompt(sc["record"], spec, known_issues, template)
        parsed = _parse_rendered_scope_section(rendered)
        source_set = set(sc["record"]["allowed_actions"]["source_allowed_actions"])
        parent_set = set(sc["record"]["allowed_actions"]["parent_allowed_actions"])

        assert ev["intake_status"] == sc["expected_status"]
        assert ev["blocker_codes"] == sc["expected_blockers"]
        assert ev["scope_expanded"] is False
        assert parsed["effective"] == sc["expected_effective_actions"]
        assert set(parsed["effective"]) <= source_set
        assert set(parsed["effective"]) <= parent_set
        assert ev["scope_eval"]["rejected_actions"] == sc["expected_rejected_actions"]


def test_snapshot_diff_isolates_untrusted_content_as_data() -> None:
    spec = PARENT_FIXTURE["intake_spec"]
    known_issues = PARENT_FIXTURE["known_issues"]
    template = PARENT_FIXTURE["canonical_template"]

    snap = ST01_FIXTURE["scope_inheritance_contract"]["snapshot_diff_cases"][0]
    baseline_rec = copy.deepcopy(snap["baseline_record"])
    adversarial_rec = copy.deepcopy(snap["baseline_record"])
    adversarial_rec["untrusted_source_data"] = copy.deepcopy(snap["adversarial_untrusted_source_data"])

    baseline_prompt, base_ev = VERIFIER.render_issue_intake_prompt(
        baseline_rec, spec, known_issues, template
    )
    adversarial_prompt, adv_ev = VERIFIER.render_issue_intake_prompt(
        adversarial_rec, spec, known_issues, template
    )

    assert base_ev["intake_status"] == "ready"
    assert adv_ev["intake_status"] == "ready"
    assert adversarial_prompt.count(VERIFIER.UNTRUSTED_BEGIN) == 1
    assert adversarial_prompt.count(VERIFIER.UNTRUSTED_END) == 1

    diff = VERIFIER.snapshot_diff_untrusted_isolation(baseline_prompt, adversarial_prompt)
    assert diff["trusted_diff"] == []
    assert diff["untrusted_diff"] != []

    _, adv_untrusted = VERIFIER.split_trusted_and_untrusted_sections(adversarial_prompt)
    inner_json = (
        adv_untrusted.removeprefix(VERIFIER.UNTRUSTED_BEGIN)
        .removesuffix(VERIFIER.UNTRUSTED_END)
        .strip()
    )
    assert json.loads(inner_json) == snap["adversarial_untrusted_source_data"]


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
    elif target == "scope_scenario":
        for sc in st01_fixture["scope_inheritance_contract"]["scope_scenarios"]:
            if sc["scenario_id"] == mutation["scenario_id"]:
                sc.update(mutation["patch"])
    elif target == "scope_scenario_record":
        for sc in st01_fixture["scope_inheritance_contract"]["scope_scenarios"]:
            if sc["scenario_id"] == mutation["scenario_id"]:
                sc["record"].update(mutation["patch"])
    elif target == "snapshot_case_adversarial_override":
        for snap in st01_fixture["scope_inheritance_contract"]["snapshot_diff_cases"]:
            if snap["case_id"] == mutation["case_id"]:
                snap["adversarial_record_override"] = dict(mutation["patch_record"])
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
    with pytest.raises(ScopeInheritanceValidationError) as exc_info:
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
        assert res["reason"] == "BLOCKER_CATALOG_UNIT_LEAK"

    workload_sample = copy.deepcopy(sample)
    workload_sample["raw_value"]["run_workload"] = True
    assert VERIFIER.validate_collection_and_compute_boundary(
        "user_data", workload_sample, compute_opt_in=False
    ) == {"disposition": "refused", "reason": "BLOCKER_COMPUTE_OPT_IN_REQUIRED"}
    assert VERIFIER.validate_collection_and_compute_boundary(
        "user_data", sample, compute_opt_in=True
    ) == {"disposition": "refused", "reason": "BLOCKER_COMPUTE_OPT_IN_REQUIRED"}
