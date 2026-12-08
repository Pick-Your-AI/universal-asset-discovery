"""Offline stdlib-only ST01 contract tests for UAD-E19-WP12-T01-ST01 (#1442).

Verifies the consent expiry and revocation illustration in
``docs/security/guide.md`` and ``tests/fixtures/security/e19-wp12-operational-privacy-consent.json``
against ``tests/fixtures/architecture/e19-wp12-st01/review_consent_expiry_illustrati.json``
and the parent T01 verifier (``tests/contracts/e19_wp12_explain_operational_privacy_cons.py``):

  - Walkthrough from grant -> active read -> revocation before next read ->
    boundary denial at exact ``withdrawn_at`` with zero hidden fallback
    (foreign-tenant active grant, stale prior notice, expired TTL grace, and
    passive-to-compute escalation all fail closed).
  - Persisted evidence vs stopped future collection: historical consent grant
    retained with ``withdrawn_at``, pre-revocation ``user_data`` observations
    preserved with ``catalog_id=None``, ``match_confidence=None``, and
    ``unverified=True``, and immutable ``audit_logs`` retained while future
    passive reads and compute execution stop immediately.
  - Replay of denied and expired consent fixtures against ``ConsentRegistry``,
    ``ConsentEnforcedCoordinator``, and ``InMemoryAuditSink`` with redacted
    audit marker inspection (``operator_metadata`` stripped, unauthorized/
    cross-tenant readers denied, and forbidden payload fields rejected).
  - Bounded-cardinality labels aligned with ``ops/observability/log-schema.json``,
    single-line scrubbed messages (<= 256 chars, no newlines/UUIDs/markers),
    and ``auditref://user_data/...`` tokens with
    ``collection_boundary == "user_data_ref_only"``.
  - 4A tombstone and legal-hold precedence on a single platform backup
    schedule (``legal_hold > tombstone > expired_ttl > kept``).
  - One-writer boundaries across ``user_data``, ``hardware_catalog``, and
    ``software_catalog`` pinned to ``database/architecture/storage/access_matrix.json``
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

DOC_PATH = ROOT / "docs" / "security" / "guide.md"
PARENT_FIXTURE_PATH = (
    ROOT / "tests" / "fixtures" / "security" / "e19-wp12-operational-privacy-consent.json"
)
PARENT_VERIFIER_PATH = (
    ROOT / "tests" / "contracts" / "e19_wp12_explain_operational_privacy_cons.py"
)
ST01_FIXTURE_PATH = (
    ROOT
    / "tests"
    / "fixtures"
    / "architecture"
    / "e19-wp12-st01"
    / "review_consent_expiry_illustrati.json"
)
CONSENT_MGMT_PATH = (
    ROOT / "services" / "api" / "user-data" / "consent-management" / "consent_management.py"
)
AUDIT_MOD_PATH = (
    ROOT / "docs" / "security" / "e16_wp12_specify_security_audit_records_and_protected_acc.py"
)
E16_CONSENT_PATH = (
    ROOT / "docs" / "security" / "e16_wp07_bind_collection_and_execution_to_explicit_consen.py"
)
AUDIT_SPEC_PATH = ROOT / "tests" / "fixtures" / "security" / "audit.json"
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


def _load_module(mod_name: str, path: Path) -> Any:
    """Load a module from path, registering a unique sys.modules key before exec_module."""
    existing = sys.modules.get(mod_name)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(mod_name, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[mod_name] = mod
    spec.loader.exec_module(mod)
    return mod


PARENT = _load_module("uad_e19_wp12_st01_parent_verifier", PARENT_VERIFIER_PATH)
CONSENT_MGMT = _load_module("uad_e19_wp12_st01_consent_mgmt", CONSENT_MGMT_PATH)
AUDIT_MOD = _load_module("uad_e19_wp12_st01_audit_mod", AUDIT_MOD_PATH)
E16_CONSENT = _load_module("uad_e19_wp12_st01_e16_consent", E16_CONSENT_PATH)

DOC_TEXT = DOC_PATH.read_text(encoding="utf-8")
PARENT_FIXTURE = json.loads(PARENT_FIXTURE_PATH.read_text(encoding="utf-8"))
ST01_FIXTURE_TEXT = ST01_FIXTURE_PATH.read_text(encoding="utf-8")
ST01_FIXTURE = json.loads(ST01_FIXTURE_TEXT)
AUDIT_SPEC = json.loads(AUDIT_SPEC_PATH.read_text(encoding="utf-8"))
ACCESS_MATRIX = json.loads(ACCESS_MATRIX_PATH.read_text(encoding="utf-8"))
LOG_SCHEMA = json.loads(LOG_SCHEMA_PATH.read_text(encoding="utf-8"))


class ConsentExpiryIllustrationError(ValueError):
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
    """Validate the ST01 consent expiry & revocation illustration bundle end-to-end."""
    # 1. Synthetic-only and non-approval guards
    if (
        st01_fixture.get("synthetic_only") is not True
        or st01_fixture.get("contains_real_pii_or_serials") is not False
        or st01_fixture.get("no_real_secrets") is not True
        or st01_fixture.get("operational_approval_granted") is not False
    ):
        raise ConsentExpiryIllustrationError(
            "non_synthetic_or_approval_violation",
            "ST01 fixture must remain synthetic-only, secret-free, and unapproved for prod",
        )

    # 2. Parent doc parity and guide sections / links
    doc_errors = PARENT.verify_doc_parity(doc_text, parent_fixture)
    if doc_errors:
        first = doc_errors[0]
        code = first.split(":", 1)[0]
        raise ConsentExpiryIllustrationError(code, first)

    contract = st01_fixture["consent_expiry_illustration_contract"]
    if tuple(contract.get("three_collections", ())) != REQUIRED_COLLECTIONS:
        raise ConsentExpiryIllustrationError(
            "three_collections_mismatch",
            f"unexpected collections {contract.get('three_collections')!r}",
        )

    for section_marker in contract.get("required_guide_sections", []):
        if section_marker not in doc_text:
            raise ConsentExpiryIllustrationError(
                "missing_guide_section",
                f"missing section marker {section_marker!r} in docs/security/guide.md",
            )

    for link_spec in contract.get("required_guide_links", []):
        target = link_spec.get("link_target", "")
        repo_path = link_spec.get("repo_path", "")
        if not target or f"({target})" not in doc_text:
            raise ConsentExpiryIllustrationError(
                "missing_required_guide_link",
                f"missing link ({target}) in docs/security/guide.md",
            )
        resolved = (DOC_PATH.parent / target).resolve()
        if not resolved.is_file() or not resolved.is_relative_to(ROOT):
            raise ConsentExpiryIllustrationError(
                "broken_guide_link",
                f"link {target!r} does not resolve inside repo root",
            )
        if resolved != (ROOT / repo_path).resolve():
            raise ConsentExpiryIllustrationError(
                "guide_link_target_mismatch",
                f"link {target!r} resolved to {resolved} != {repo_path}",
            )

    # 3. Consent grant -> revocation before next read & zero hidden fallback
    if contract.get("forbid_hidden_fallback") is not True:
        raise ConsentExpiryIllustrationError(
            "hidden_fallback_forbidden",
            "forbid_hidden_fallback must be True",
        )

    steps = contract.get("walkthrough_steps", [])
    parent_steps = parent_fixture.get("consent_expiry_walkthrough", [])
    if [s["step_id"] for s in steps] != [s["step_id"] for s in parent_steps]:
        raise ConsentExpiryIllustrationError(
            "walkthrough_step_mismatch",
            "ST01 walkthrough steps diverged from parent fixture",
        )

    revoke_step_id = contract.get("revocation_before_next_read_step")
    seen_revoke = False
    for step, parent_step in zip(steps, parent_steps):
        sid = step["step_id"]
        if step.get("hidden_fallback_allowed") is not False:
            raise ConsentExpiryIllustrationError(
                "hidden_fallback_forbidden",
                f"{sid} cannot allow hidden fallback",
            )
        if step.get("persisted_evidence_retained") is not True:
            raise ConsentExpiryIllustrationError(
                "persisted_evidence_must_remain",
                f"{sid} must retain persisted historical evidence",
            )
        if sid == revoke_step_id:
            seen_revoke = True
            if step.get("consent_state") != "revoked":
                raise ConsentExpiryIllustrationError(
                    "revocation_state_invalid",
                    f"{sid} must transition consent_state to revoked",
                )
            if step.get("future_collection_allowed") is not False:
                raise ConsentExpiryIllustrationError(
                    "future_collection_not_stopped",
                    f"{sid} must stop future collection immediately",
                )
        elif seen_revoke:
            if step.get("expected_decision") != "denied":
                raise ConsentExpiryIllustrationError(
                    "revoked_boundary_must_deny",
                    f"{sid} after revocation must deny",
                )
            if step.get("future_collection_allowed") is not False:
                raise ConsentExpiryIllustrationError(
                    "future_collection_not_stopped",
                    f"{sid} after revocation/expiry must keep future_collection_allowed=False",
                )
        if step.get("expected_reason") != parent_step.get("expected_reason"):
            raise ConsentExpiryIllustrationError(
                "walkthrough_reason_mismatch",
                f"{sid} reason {step.get('expected_reason')!r} != {parent_step.get('expected_reason')!r}",
            )

    if not seen_revoke:
        raise ConsentExpiryIllustrationError(
            "missing_revocation_step",
            f"revocation step {revoke_step_id!r} not found",
        )

    # 4. Persisted evidence vs stopped future collection matrix
    ps_rows = contract.get("persisted_vs_stopped_matrix", [])
    parent_ps = parent_fixture.get("persisted_vs_stopped", [])
    if [r["artifact_or_capability"] for r in ps_rows] != [
        r["artifact_or_capability"] for r in parent_ps
    ]:
        raise ConsentExpiryIllustrationError(
            "persisted_vs_stopped_mismatch",
            "ST01 persisted_vs_stopped_matrix does not match parent fixture",
        )
    for row in ps_rows:
        if row.get("admits_new_rows") is not False:
            raise ConsentExpiryIllustrationError(
                "stopped_capability_admitted_rows",
                f"{row['artifact_or_capability']} must not admit new rows after revocation",
            )
        if row["artifact_or_capability"].startswith("future_") and (
            row.get("post_revocation_disposition") != "stopped_immediately"
        ):
            raise ConsentExpiryIllustrationError(
                "future_collection_not_stopped",
                f"{row['artifact_or_capability']} must be stopped_immediately",
            )

    # 5. Pre-revocation observation lineage & unverified isolation
    pre_obs = contract["pre_revocation_observation"]
    if pre_obs.get("target_collection") != "user_data":
        raise ConsentExpiryIllustrationError(
            "unit_record_outside_user_data",
            f"pre-revocation observation target_collection={pre_obs.get('target_collection')!r}",
        )
    if (
        pre_obs.get("catalog_id") is not None
        or pre_obs.get("match_confidence") is not None
        or pre_obs.get("unverified") is not True
    ):
        raise ConsentExpiryIllustrationError(
            "unverified_lineage_violated",
            "pre-revocation observation must preserve catalog_id=None, match_confidence=None, unverified=True",
        )

    # 6. Forbidden fallback probes
    for probe in contract.get("forbidden_fallback_probes", []):
        if probe.get("expected_decision") != "denied":
            raise ConsentExpiryIllustrationError(
                "hidden_fallback_forbidden",
                f"{probe['probe_id']} must deny",
            )
        if probe.get("hidden_fallback_used") is not False:
            raise ConsentExpiryIllustrationError(
                "hidden_fallback_forbidden",
                f"{probe['probe_id']} must never use hidden fallback",
            )
        if probe.get("new_rows_written") != 0:
            raise ConsentExpiryIllustrationError(
                "future_collection_not_stopped",
                f"{probe['probe_id']} must write 0 rows",
            )

    # 7. Bounded-cardinality labels, single-line scrubbed messages, and auditref://user_data/...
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
                raise ConsentExpiryIllustrationError(
                    "unbounded_label_cardinality",
                    f"{evt_id} uses forbidden/unbounded label key {key!r}",
                )
            if key in allowed_enums and val not in allowed_enums[key]:
                raise ConsentExpiryIllustrationError(
                    "undeclared_label_value",
                    f"{evt_id} label {key}={val!r} outside bounded enum",
                )
        if set(labels.keys()) != allowed_label_keys:
            raise ConsentExpiryIllustrationError(
                "unbounded_label_cardinality",
                f"{evt_id} label key set mismatch",
            )

        msg = evt.get("message", "")
        if not line_re.fullmatch(msg):
            raise ConsentExpiryIllustrationError(
                "multiline_or_unscrubbed_message",
                f"{evt_id} message violates single-line scrubbed regex",
            )
        if UUID_RE.search(msg) or LOCAL_HOME_PATH_RE.search(msg):
            raise ConsentExpiryIllustrationError(
                "multiline_or_unscrubbed_message",
                f"{evt_id} message leaks raw UUID or local path",
            )
        for marker in forbidden_markers:
            if marker in msg:
                raise ConsentExpiryIllustrationError(
                    "multiline_or_unscrubbed_message",
                    f"{evt_id} message leaks forbidden marker {marker!r}",
                )
        for rx, secret_label in SECRET_PATTERNS:
            if rx.search(msg):
                raise ConsentExpiryIllustrationError(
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
                raise ConsentExpiryIllustrationError(
                    "invalid_audit_ref",
                    f"{evt_id} invalid audit_ref {audit_ref!r}",
                )
            if boundary != "user_data_ref_only":
                raise ConsentExpiryIllustrationError(
                    "collection_boundary_mismatch",
                    f"{evt_id} collection_boundary {boundary!r} != 'user_data_ref_only'",
                )

    # 8. 4A retention tombstone & legal-hold precedence
    four_a = st01_fixture["four_a_retention_tombstone_precedence"]
    if four_a.get("backup_schedule_mode") != "single_platform_schedule":
        raise ConsentExpiryIllustrationError(
            "per_tenant_backup_schedule_forbidden",
            "4A requires single_platform_schedule",
        )
    if four_a.get("per_tenant_backup_schedules_allowed") is not False:
        raise ConsentExpiryIllustrationError(
            "per_tenant_backup_schedule_forbidden",
            "per_tenant_backup_schedules_allowed must be False",
        )
    if four_a.get("tombstone_storage_schema") != "user_data":
        raise ConsentExpiryIllustrationError(
            "tombstone_schema_violation",
            "tombstones must remain in user_data",
        )
    if tuple(four_a.get("covered_schemas", ())) != REQUIRED_COLLECTIONS:
        raise ConsentExpiryIllustrationError(
            "three_collections_mismatch",
            "4A backup coverage must match three collections",
        )

    for rec in four_a.get("reconciliation_records", []):
        computed = _reconcile_4a_record(rec)
        expected = rec.get("expected_disposition")
        if computed != expected:
            if rec.get("active_legal_hold") is True and expected != "held":
                raise ConsentExpiryIllustrationError(
                    "legal_hold_precedence_violated",
                    f"{rec.get('record_id')} legal hold overridden by {expected!r}",
                )
            if rec.get("tombstoned") is True and expected == "kept":
                raise ConsentExpiryIllustrationError(
                    "tombstone_resurrection_forbidden",
                    f"{rec.get('record_id')} tombstoned record resurrected as kept",
                )
            raise ConsentExpiryIllustrationError(
                "four_a_reconciliation_mismatch",
                f"{rec.get('record_id')} computed {computed!r} != {expected!r}",
            )

    # 9. One-writer boundaries (schemas, access matrix roles, and artifact leases)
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
            raise ConsentExpiryIllustrationError(
                "competing_writer_refused",
                f"{schema_name} must have exactly one writer, got {writers!r}",
            )
        writer_role = writers[0]
        if writer_role != expected_schema_writer.get(schema_name):
            raise ConsentExpiryIllustrationError(
                "catalog_writer_boundary_violation",
                f"{schema_name} writer {writer_role!r} violates one-writer schema boundary",
            )
        role_grants = grants.get(writer_role, {})
        for tbl in writer_spec.get("allowed_tables", []):
            if tbl not in role_grants:
                raise ConsentExpiryIllustrationError(
                    "missing_writer_grant",
                    f"{writer_role} missing grant on {tbl}",
                )
        for granted_tbl in role_grants:
            if not granted_tbl.startswith(f"{schema_name}."):
                raise ConsentExpiryIllustrationError(
                    "cross_schema_writer_violation",
                    f"{writer_role} granted write outside {schema_name}: {granted_tbl}",
                )

    for ro_role in ow["read_only_roles"]:
        for tbl, ops in grants.get(ro_role, {}).items():
            write_ops = [op for op in ops if op != "SELECT"]
            if write_ops:
                raise ConsentExpiryIllustrationError(
                    "reader_write_violation",
                    f"read-only role {ro_role} granted {write_ops!r} on {tbl}",
                )

    seen_artifacts: set[str] = set()
    for lease in ow["artifact_writer_leases"]:
        lease_id = lease.get("lease_id", "<unknown>")
        artifact = lease.get("artifact_path", "")
        if artifact in seen_artifacts:
            raise ConsentExpiryIllustrationError(
                "overlapping_artifact_scope",
                f"duplicate lease on {artifact}",
            )
        seen_artifacts.add(artifact)
        writers = lease.get("assigned_writers", [])
        if len(writers) != 1:
            raise ConsentExpiryIllustrationError(
                "competing_writer_refused",
                f"{lease_id} must have exactly one writer",
            )
        if lease.get("reviewer") == writers[0]:
            raise ConsentExpiryIllustrationError(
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

    assert ST01_FIXTURE["work_item"] == "UAD-E19-WP12-T01-ST01"
    assert ST01_FIXTURE["issue_number"] == 1442
    assert ST01_FIXTURE["parent_work_item"] == "UAD-E19-WP12-T01"
    assert ST01_FIXTURE["parent_issue_number"] == 1421
    assert ST01_FIXTURE["deliverables"] == ["docs/security/guide.md"]
    assert ST01_FIXTURE["synthetic_only"] is True
    assert ST01_FIXTURE["contains_real_pii_or_serials"] is False
    assert ST01_FIXTURE["no_real_secrets"] is True
    assert ST01_FIXTURE["operational_approval_granted"] is False

    for pin in ST01_FIXTURE["pinned_inputs"]:
        target = (ROOT / pin["path"]).resolve()
        assert target.is_file(), pin["path"]
        assert target.is_relative_to(ROOT), pin["path"]
        actual = "sha256:" + hashlib.sha256(target.read_bytes()).hexdigest()
        assert actual == pin["sha256"], (pin["path"], actual, pin["sha256"])

    self_text = Path(__file__).read_text(encoding="utf-8")
    for label, text in (
        ("guide.md", DOC_TEXT),
        ("review_consent_expiry_illustrati.json", ST01_FIXTURE_TEXT),
        ("test_e19_wp12_st01_review_consent_expiry_illustrati.py", self_text),
    ):
        assert LOCAL_HOME_PATH_RE.search(text) is None, label
        for rx, secret_kind in SECRET_PATTERNS:
            assert rx.search(text) is None, (label, secret_kind)


# ---------------------------------------------------------------------------
# 2. Parent T01 verifier parity & ST01 consent expiry / revocation replay
# ---------------------------------------------------------------------------


def test_parent_t01_verifier_and_st01_positive_bundle_pass() -> None:
    assert PARENT.validate_guide_deliverable(ROOT, DOC_TEXT, copy.deepcopy(PARENT_FIXTURE)) == []
    validate_st01_bundle(
        DOC_TEXT,
        copy.deepcopy(PARENT_FIXTURE),
        copy.deepcopy(ST01_FIXTURE),
        copy.deepcopy(ACCESS_MATRIX),
    )


def test_st01_grant_to_revocation_before_next_read_and_no_hidden_fallback() -> None:
    """Walk grant -> active read -> revoke before next read -> denied & persisted vs stopped."""
    replay = PARENT_FIXTURE["consent_replay_fixture"]
    grant_data = replay["synthetic_grant"]
    foreign_grant_data = replay["foreign_tenant_active_grant"]
    stale_grant_data = replay["stale_notice_prior_grant"]

    registry = CONSENT_MGMT.ConsentRegistry(
        [
            CONSENT_MGMT.Grant(**grant_data),
            CONSENT_MGMT.Grant(**foreign_grant_data),
        ]
    )

    # Step 1: Active read before revocation succeeds
    active_eval = registry.evaluate(
        CONSENT_MGMT.EvaluationRequest(
            tenant_id=grant_data["tenant_id"],
            purpose="passive_discovery",
            category="hardware",
            policy_version=replay["policy_version"],
            at=replay["read_active_at"],
            device_id=grant_data["device_id"],
        )
    )
    assert active_eval.decision == "allowed"
    assert active_eval.reason == CONSENT_MGMT.REASON_CONSENT_ACTIVE
    assert active_eval.evidence["matching_grant_ids"] == [grant_data["grant_id"]]

    # Step 2: Revoke BEFORE the next scheduled read
    registry.withdraw(grant_data["grant_id"], replay["revoke_at"])

    # Step 3: Next read at exact withdrawn_at boundary -> DENIED, foreign active grant ignored
    boundary_eval = registry.evaluate(
        CONSENT_MGMT.EvaluationRequest(
            tenant_id=grant_data["tenant_id"],
            purpose="passive_discovery",
            category="hardware",
            policy_version=replay["policy_version"],
            at=replay["read_boundary_at"],
            device_id=grant_data["device_id"],
        )
    )
    assert boundary_eval.decision == "denied"
    assert boundary_eval.reason == CONSENT_MGMT.REASON_WITHDRAWN_CONSENT
    assert foreign_grant_data["grant_id"] not in boundary_eval.evidence["matching_grant_ids"]

    # Step 4: Post-revocation read remains denied; stale notice cannot act as hidden fallback
    post_eval = registry.evaluate(
        CONSENT_MGMT.EvaluationRequest(
            tenant_id=grant_data["tenant_id"],
            purpose="passive_discovery",
            category="hardware",
            policy_version=replay["policy_version"],
            at=replay["read_post_revoke_at"],
            device_id=grant_data["device_id"],
        )
    )
    assert post_eval.decision == "denied"
    assert post_eval.reason == CONSENT_MGMT.REASON_WITHDRAWN_CONSENT

    stale_registry = CONSENT_MGMT.ConsentRegistry([CONSENT_MGMT.Grant(**stale_grant_data)])
    stale_eval = stale_registry.evaluate(
        CONSENT_MGMT.EvaluationRequest(
            tenant_id=grant_data["tenant_id"],
            purpose="passive_discovery",
            category="hardware",
            policy_version=replay["policy_version"],
            at=replay["read_post_revoke_at"],
            device_id=grant_data["device_id"],
        )
    )
    assert stale_eval.decision == "denied"
    assert stale_eval.reason == CONSENT_MGMT.REASON_REVISED_NOTICE

    # Step 5: Compute escalation from passive discovery fails closed (zero fallback)
    compute_eval = registry.evaluate(
        CONSENT_MGMT.EvaluationRequest(
            tenant_id=grant_data["tenant_id"],
            purpose="compute_participation",
            category="compute",
            policy_version=replay["policy_version"],
            at=replay["read_active_at"],
            device_id=grant_data["device_id"],
        )
    )
    assert compute_eval.decision == "denied"
    assert compute_eval.reason == CONSENT_MGMT.REASON_NO_INVENTORY_WORK_AUTH

    # Persisted evidence: historical grant retained with withdrawn_at
    retained = registry.history(grant_data["grant_id"])
    assert retained is not None
    assert retained.grant_id == grant_data["grant_id"]
    assert retained.withdrawn_at == replay["revoke_at"]


def test_st01_expired_consent_replay_and_redacted_audit_markers() -> None:
    """Replay denied/expired consent fixtures and inspect redacted audit markers."""
    result = PARENT.replay_consent_expiry_walkthrough(ROOT, PARENT_FIXTURE)
    expectations = ST01_FIXTURE["consent_expiry_illustration_contract"][
        "redacted_audit_marker_expectations"
    ]

    assert result["before_expiry_eval"]["decision"] == "allowed"
    assert result["before_expiry_eval"]["reason"] == "consent_active"
    assert result["at_expiry_eval"]["decision"] == "denied"
    assert result["at_expiry_eval"]["reason"] == "expired_consent"

    events = result["tenant_visible_audit"]
    assert [ev["event_type"] for ev in events] == expectations["required_event_sequence"]
    strip_keys = set(expectations["strip_operator_only_keys"])
    forbidden_keys = set(expectations["forbidden_payload_keys"])

    for ev in events:
        assert ev["source_collection"] == expectations["required_source_collection"]
        assert ev["retention_class"] == expectations["required_retention_class"]
        serialized_keys = set(ev.keys()) | set(ev.get("metadata", {}).keys())
        assert not (serialized_keys & strip_keys)
        assert not (serialized_keys & forbidden_keys)

    # Replay expired-consent denial + forbidden payload rejection on InMemoryAuditSink
    sink = AUDIT_MOD.InMemoryAuditSink(AUDIT_SPEC)
    writer = AUDIT_MOD.AuditPrincipal(role="audit_writer_service", actor_id="consent-svc-synthetic")
    tenant_id = PARENT_FIXTURE["tenants"]["tenant_a"]
    device_id = PARENT_FIXTURE["devices"]["device_a"]

    sink.append(
        writer,
        {
            "event_id": "e1900000-0000-4000-8000-000000000101",
            "schema_version": "1.0.0",
            "retention_class": "audit_logs",
            "event_type": "consent.execution_denied",
            "operation_domain": "consent",
            "actor_category": "collector_service",
            "actor_id": "collector-synthetic-device-01",
            "action": "consent.authorize_execution",
            "tenant_scope": {
                "tenant_id": tenant_id,
                "scope_kind": "device",
                "device_id": device_id,
            },
            "outcome": "denied",
            "observed_at": PARENT_FIXTURE["consent_replay_fixture"]["expiry_boundary_at"],
            "ingested_at": PARENT_FIXTURE["consent_replay_fixture"]["expiry_boundary_at"],
            "ingestion_status": "timely",
            "correlation_id": "corr-e19-wp12-st01-exp",
            "source_collection": "user_data",
            "metadata": {
                "denial_reason": "expired_consent",
                "hidden_fallback_used": False,
            },
            "operator_metadata": {
                "policy_rule_id": "rule-expiry-boundary-01",
                "node_region": "synthetic-region-1",
            },
        },
    )

    reader = AUDIT_MOD.AuditPrincipal(
        role="tenant_audit_reader",
        actor_id="tenant-auditor-synthetic",
        tenant_id=tenant_id,
    )
    visible = sink.query(reader, tenant_id=tenant_id)
    assert len(visible) == 1
    assert visible[0]["outcome"] == "denied"
    assert visible[0]["metadata"]["denial_reason"] == "expired_consent"
    assert visible[0]["metadata"]["hidden_fallback_used"] is False
    assert "operator_metadata" not in visible[0]

    # Forbidden raw payload / credential field fails closed
    with pytest.raises(AUDIT_MOD.AuditError) as exc_info:
        sink.append(
            writer,
            {
                "event_id": "e1900000-0000-4000-8000-000000000102",
                "schema_version": "1.0.0",
                "retention_class": "audit_logs",
                "event_type": "consent.execution_denied",
                "operation_domain": "consent",
                "actor_category": "collector_service",
                "actor_id": "collector-synthetic-device-01",
                "action": "consent.authorize_execution",
                "tenant_scope": {
                    "tenant_id": tenant_id,
                    "scope_kind": "device",
                    "device_id": device_id,
                },
                "outcome": "denied",
                "observed_at": "2026-06-15T12:00:05Z",
                "ingested_at": "2026-06-15T12:00:05Z",
                "ingestion_status": "timely",
                "correlation_id": "corr-e19-wp12-st01-leak",
                "source_collection": "user_data",
                "metadata": {
                    "denial_reason": "expired_consent",
                    "unit_serial": "synthetic-forbidden-serial-example",
                },
            },
        )
    assert exc_info.value.code == AUDIT_MOD.AuditErrorCode.FORBIDDEN_PAYLOAD_FIELD


def test_st01_stopped_future_compute_vs_persisted_passive_records() -> None:
    """Verify revocation stops future compute/reads while retaining historical consent records."""
    tenant_a = PARENT_FIXTURE["tenants"]["tenant_a"]
    device_a = PARENT_FIXTURE["devices"]["device_a"]
    limits = E16_CONSENT.ResourceLimits(
        max_cpu_percent=20,
        max_gpu_percent=0,
        max_memory_mb=512,
        max_concurrent_tasks=1,
        allow_on_battery=False,
        max_duration_seconds=120,
    )
    passive_rec = E16_CONSENT.ConsentRecord(
        consent_id="c1900000-0000-4000-8000-00000000e191",
        tenant_id=tenant_a,
        device_id=device_a,
        device_name="synthetic-workstation-01",
        capability="passive_discovery",
        source_families=("boinc",),
        schema_version="1.0.0",
        policy_version="notice-2026-06",
        consent_version=1,
        actor="synthetic-admin-alpha",
        state="active",
        effective_at="2026-06-01T00:00:00Z",
        expires_at="2026-07-01T00:00:00Z",
    )
    compute_rec = E16_CONSENT.ConsentRecord(
        consent_id="c1900000-0000-4000-8000-00000000e192",
        tenant_id=tenant_a,
        device_id=device_a,
        device_name="synthetic-workstation-01",
        capability="compute_participation",
        source_families=("boinc",),
        schema_version="1.0.0",
        policy_version="notice-2026-06",
        consent_version=1,
        actor="synthetic-admin-alpha",
        state="active",
        effective_at="2026-06-01T00:00:00Z",
        expires_at="2026-07-01T00:00:00Z",
        resource_limits=limits,
    )
    store = E16_CONSENT.UserDataConsentStore([passive_rec, compute_rec])
    boundary = E16_CONSENT.FakeExecutionBoundary()
    coordinator = E16_CONSENT.ConsentEnforcedCoordinator(store=store, execution_boundary=boundary)

    # Pre-revocation passive observation persisted with catalog_id=None, unverified lineage
    passive_eval, obs = coordinator.run_passive_discovery(
        tenant_id=tenant_a,
        device_id=device_a,
        source_family="boinc",
        operation="get_host_info",
        policy_version="notice-2026-06",
        at="2026-06-05T12:00:00Z",
    )
    assert passive_eval.decision == "allowed"
    assert obs is not None
    assert obs.catalog_id is None
    assert obs.match_confidence is None
    assert boundary.call_count == 0

    # Revoke compute_participation before next dispatch -> future collection/execution stopped
    coordinator.reconcile_on_revocation(
        tenant_id=tenant_a,
        device_id=device_a,
        actor="synthetic-admin-alpha",
        revoked_at="2026-06-10T08:00:00Z",
    )
    task = E16_CONSENT.WorkloadTask(
        task_id="task-st01-revoked-01",
        tenant_id=tenant_a,
        device_id=device_a,
        source_family="boinc",
        operation="fetch_work",
        policy_version="notice-2026-06",
        requested_resources={
            "cpu_percent": 15,
            "gpu_percent": 0,
            "memory_mb": 256,
            "on_battery": False,
            "duration_seconds": 60,
        },
        queued_at="2026-06-10T08:01:00Z",
    )
    coordinator.enqueue_workload(task)
    decision = coordinator.dispatch_pending(at="2026-06-10T08:02:00Z")[0]
    assert decision.dispatched is False
    assert decision.reason == "revoked_consent"
    assert boundary.call_count == 0


def test_log_schema_regex_and_enum_alignment() -> None:
    policy = ST01_FIXTURE["bounded_cardinality_and_logging_policy"]
    assert policy["audit_ref_regex"] == LOG_SCHEMA["properties"]["audit_ref"]["pattern"]
    assert policy["single_line_message_regex"] == LOG_SCHEMA["properties"]["message"]["pattern"]
    assert policy["allowed_label_enums"]["component"] == LOG_SCHEMA["properties"]["component"]["enum"]
    assert policy["allowed_label_enums"]["outcome"] == LOG_SCHEMA["properties"]["outcome"]["enum"]
    assert policy["allowed_label_enums"]["error_code"] == LOG_SCHEMA["properties"]["error_code"]["enum"]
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
# 3. Fail-closed negative controls (NC-01..NC-24)
# ---------------------------------------------------------------------------


def _apply_negative_mutation(
    doc_text: str,
    parent_fixture: dict[str, Any],
    st01_fixture: dict[str, Any],
    access_matrix: dict[str, Any],
    mutation: dict[str, Any],
) -> tuple[str, dict[str, Any], dict[str, Any], dict[str, Any]]:
    target = mutation["target"]
    contract = st01_fixture["consent_expiry_illustration_contract"]
    if target == "contract_field":
        contract.update(mutation["patch"])
    elif target == "walkthrough_step":
        sid = mutation["step_id"]
        for row in contract["walkthrough_steps"]:
            if row["step_id"] == sid:
                row.update(mutation["patch"])
    elif target == "persisted_vs_stopped_row":
        art = mutation["artifact_or_capability"]
        for row in contract["persisted_vs_stopped_matrix"]:
            if row["artifact_or_capability"] == art:
                row.update(mutation["patch"])
    elif target == "fallback_probe":
        pid = mutation["probe_id"]
        for row in contract["forbidden_fallback_probes"]:
            if row["probe_id"] == pid:
                row.update(mutation["patch"])
    elif target == "pre_revocation_observation":
        contract["pre_revocation_observation"].update(mutation["patch"])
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
    with pytest.raises(ConsentExpiryIllustrationError) as exc_info:
        validate_st01_bundle(doc_text, parent_fix, st01_fix, matrix)
    assert exc_info.value.code == control["expected_error_code"], (
        control["case_id"],
        exc_info.value.code,
        exc_info.value.detail,
    )
