"""Executable operational privacy, consent, and access-control verifier (UAD-E19-WP12-T01 / #1421).

Stdlib-only Python 3.12+ verifier covering:
  - Normative markdown table extraction and doc-to-fixture parity checks for
    docs/security/guide.md against
    tests/fixtures/security/e19-wp12-operational-privacy-consent.json.
  - SHA-256 verification of pinned upstream contracts and fixtures.
  - Validation of sensitive access paths: every sensitive access path maps to
    a control owner, collection boundary, tenant enforcement rule, denied
    consent response, and suspected data leak response.
  - Placeholder & secret-hygiene verification on credential rotation
    instructions and tabletop fixtures (zero real keys/tokens/local paths).
  - ST01 consent-expiry & revocation illustration replay against the repo's
    ConsentRegistry and InMemoryAuditSink (grant -> read -> revoke before next
    read -> denied with zero hidden fallback -> persisted evidence vs stopped
    future collection -> redacted audit markers).
  - Defensive tabletop scenarios with synthetic tokens and fail-closed access
    proofs across passive/compute consent separation, cross-tenant probes,
    credential rotation grace/expiry/revocation, and suspected leak redaction.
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

REQUIRED_TABLES = (
    "inventory-scopes",
    "sensitive-access-paths",
    "redaction-rules",
    "credential-rotation-instructions",
    "consent-expiry-walkthrough",
    "persisted-vs-stopped",
    "tabletop-scenarios",
)

REQUIRED_SENSITIVE_PATH_IDS = (
    "PATH-01-DEVICE-ENROLLMENT",
    "PATH-02-PASSIVE-INGEST",
    "PATH-03-RAW-ENVELOPE-WRITE",
    "PATH-04-NORMALIZE-AND-MATCH",
    "PATH-05-SINGLE-TENANT-READ",
    "PATH-06-SHARED-CATALOG-READ",
    "PATH-07-CONSENT-AND-COMPUTE-GATE",
    "PATH-08-ASYNC-RAW-EXPORT",
    "PATH-09-AUDIT-LOG-ACCESS",
    "PATH-10-SUBJECT-DELETION",
)

FORBIDDEN_OWNER_MARKERS = frozenset({"", "unknown", "tbd", "none", "unassigned", "n/a"})

FORBIDDEN_SECRET_PATTERNS = (
    (re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"), "private_key_block"),
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "aws_access_key"),
    (re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}"), "github_token"),
    (re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}"), "slack_token"),
    (re.compile(r"\bsk[-_]live_[A-Za-z0-9]{10,}"), "stripe_live_key"),
    (re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"), "jwt_token"),
)


def _load_module(mod_name: str, path: Path) -> Any:
    """Load a Python module from path, registering sys.modules before exec_module."""
    existing = sys.modules.get(mod_name)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(mod_name, path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load module spec from {path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


def parse_markdown_table(markdown_text: str, marker: str) -> list[dict[str, str]]:
    """Extract a marker-delimited markdown table as a list of normalized row dicts."""
    begin = f"<!-- BEGIN {marker} -->"
    end = f"<!-- END {marker} -->"
    pattern = re.compile(re.escape(begin) + r"\s*(.*?)\s*" + re.escape(end), re.DOTALL)
    match = pattern.search(markdown_text)
    if match is None:
        raise ValueError(f"Missing markdown table markers for '{marker}'")

    lines = [
        line.strip()
        for line in match.group(1).splitlines()
        if line.strip().startswith("|")
    ]
    if len(lines) < 3:
        raise ValueError(f"Markdown table '{marker}' must have header, separator, and rows")

    def split_row(row_line: str) -> list[str]:
        cells = [cell.strip() for cell in row_line.strip("|").split("|")]
        return [re.sub(r"^`(.*)`$", r"\1", cell) for cell in cells]

    headers = split_row(lines[0])
    rows: list[dict[str, str]] = []
    for data_line in lines[2:]:
        values = split_row(data_line)
        if len(values) != len(headers):
            raise ValueError(
                f"Row width mismatch in '{marker}': expected {len(headers)}, got {len(values)}"
            )
        rows.append(dict(zip(headers, values)))
    return rows


def verify_pinned_inputs(repo_root: Path, fixture: dict[str, Any]) -> list[str]:
    """Verify SHA-256 digests of all pinned upstream files."""
    violations: list[str] = []
    for item in fixture.get("pinned_inputs", []):
        rel_path = item.get("path", "")
        expected_sha = item.get("sha256", "")
        target = repo_root / rel_path
        if not target.is_file():
            violations.append(f"pinned_input_missing:{rel_path}")
            continue
        actual_sha = "sha256:" + hashlib.sha256(target.read_bytes()).hexdigest()
        if actual_sha != expected_sha:
            violations.append(f"pinned_digest_mismatch:{rel_path}:{actual_sha}")
    return violations


def validate_sensitive_access_paths(paths: list[dict[str, Any]]) -> list[str]:
    """Validate that every sensitive access path declares owner and denial/leak responses."""
    violations: list[str] = []
    seen_ids: set[str] = set()
    for entry in paths:
        path_id = entry.get("path_id", "").strip()
        if not path_id:
            violations.append("sensitive_path_missing_id")
            continue
        if path_id in seen_ids:
            violations.append(f"duplicate_sensitive_path:{path_id}")
        seen_ids.add(path_id)

        owner = str(entry.get("control_owner", "")).strip()
        if owner.lower() in FORBIDDEN_OWNER_MARKERS:
            violations.append(f"missing_control_owner:{path_id}")

        for req_field in (
            "surface_or_interface",
            "collection_boundary",
            "tenant_boundary_enforcement",
            "denied_consent_response",
            "suspected_leak_response",
        ):
            val = str(entry.get(req_field, "")).strip()
            if not val or val.lower() in FORBIDDEN_OWNER_MARKERS:
                violations.append(f"missing_{req_field}:{path_id}")

        boundary = str(entry.get("collection_boundary", ""))
        if not any(c in boundary for c in ("user_data", "hardware_catalog", "software_catalog")):
            violations.append(f"invalid_collection_boundary:{path_id}:{boundary}")

    for required_id in REQUIRED_SENSITIVE_PATH_IDS:
        if required_id not in seen_ids:
            violations.append(f"missing_required_sensitive_path:{required_id}")
    return violations


def validate_rotation_placeholders(rotations: list[dict[str, Any]]) -> list[str]:
    """Verify rotation entries use canonical secretref:// placeholders and zero real secrets."""
    violations: list[str] = []
    for item in rotations:
        secret_class = item.get("secret_class", "")
        ref_fmt = item.get("placeholder_reference_format", "")
        if not ref_fmt.startswith("secretref://<env_ns>/"):
            violations.append(f"rotation_missing_secretref_placeholder:{secret_class}")
        if "<" not in item.get("procedure", "") or ">" not in item.get("procedure", ""):
            violations.append(f"rotation_procedure_missing_placeholders:{secret_class}")
        serialized = json.dumps(item)
        for rx, label in FORBIDDEN_SECRET_PATTERNS:
            if rx.search(serialized):
                violations.append(f"rotation_secret_leak:{secret_class}:{label}")
    return violations


def verify_doc_parity(doc_text: str, fixture: dict[str, Any]) -> list[str]:
    """Verify doc-to-fixture parity across all normative tables in docs/security/guide.md."""
    violations: list[str] = []

    for marker in REQUIRED_TABLES:
        try:
            parse_markdown_table(doc_text, marker)
        except ValueError as exc:
            violations.append(f"table_parse_error:{marker}:{exc}")

    if violations:
        return violations

    # 1. inventory-scopes
    doc_scopes = parse_markdown_table(doc_text, "inventory-scopes")
    fix_scopes = fixture["inventory_scopes"]
    if [r["Scope ID"] for r in doc_scopes] != [r["scope_id"] for r in fix_scopes]:
        violations.append("inventory_scopes_id_mismatch")
    for doc_row, fix_row in zip(doc_scopes, fix_scopes):
        if doc_row["Collection Boundary"] != fix_row["collection_boundary"]:
            violations.append(f"inventory_scope_boundary_mismatch:{fix_row['scope_id']}")
        if doc_row["Authorizes Work Execution"] != fix_row["authorizes_work_execution"]:
            violations.append(f"inventory_scope_exec_mismatch:{fix_row['scope_id']}")
        if doc_row["Requires Explicit Opt-In"] != fix_row["requires_explicit_opt_in"]:
            violations.append(f"inventory_scope_optin_mismatch:{fix_row['scope_id']}")
        if doc_row["Default State"] != fix_row["default_state"]:
            violations.append(f"inventory_scope_default_mismatch:{fix_row['scope_id']}")

    # 2. sensitive-access-paths
    doc_paths = parse_markdown_table(doc_text, "sensitive-access-paths")
    fix_paths = fixture["sensitive_access_paths"]
    if [r["Path ID"] for r in doc_paths] != [r["path_id"] for r in fix_paths]:
        violations.append("sensitive_paths_id_mismatch")
    for doc_row, fix_row in zip(doc_paths, fix_paths):
        if doc_row["Control Owner"] != fix_row["control_owner"]:
            violations.append(f"sensitive_path_owner_mismatch:{fix_row['path_id']}")
        if doc_row["Collection Boundary"] != fix_row["collection_boundary"]:
            violations.append(f"sensitive_path_boundary_mismatch:{fix_row['path_id']}")

    # 3. redaction-rules
    doc_redaction = parse_markdown_table(doc_text, "redaction-rules")
    fix_redaction = fixture["redaction_rules"]
    if [r["Surface"] for r in doc_redaction] != [r["surface"] for r in fix_redaction]:
        violations.append("redaction_rules_surface_mismatch")

    # 4. credential-rotation-instructions
    doc_rot = parse_markdown_table(doc_text, "credential-rotation-instructions")
    fix_rot = fixture["credential_rotation_instructions"]
    if [r["Secret Class"] for r in doc_rot] != [r["secret_class"] for r in fix_rot]:
        violations.append("credential_rotation_class_mismatch")
    for doc_row, fix_row in zip(doc_rot, fix_rot):
        if doc_row["Placeholder Reference Format"] != fix_row["placeholder_reference_format"]:
            violations.append(f"credential_rotation_placeholder_mismatch:{fix_row['secret_class']}")
        if doc_row["Holder Role"] != fix_row["holder_role"]:
            violations.append(f"credential_rotation_role_mismatch:{fix_row['secret_class']}")

    # 5. consent-expiry-walkthrough
    doc_ce = parse_markdown_table(doc_text, "consent-expiry-walkthrough")
    fix_ce = fixture["consent_expiry_walkthrough"]
    if [r["Step ID"] for r in doc_ce] != [r["step_id"] for r in fix_ce]:
        violations.append("consent_expiry_step_id_mismatch")
    for doc_row, fix_row in zip(doc_ce, fix_ce):
        if doc_row["Timestamp (UTC)"] != fix_row["timestamp_utc"]:
            violations.append(f"consent_expiry_ts_mismatch:{fix_row['step_id']}")
        if doc_row["Consent State"] != fix_row["consent_state"]:
            violations.append(f"consent_expiry_state_mismatch:{fix_row['step_id']}")

    # 6. persisted-vs-stopped
    doc_ps = parse_markdown_table(doc_text, "persisted-vs-stopped")
    fix_ps = fixture["persisted_vs_stopped"]
    if [r["Artifact / Capability"] for r in doc_ps] != [r["artifact_or_capability"] for r in fix_ps]:
        violations.append("persisted_vs_stopped_mismatch")

    # 7. tabletop-scenarios
    doc_tt = parse_markdown_table(doc_text, "tabletop-scenarios")
    fix_tt = fixture["tabletop_scenarios"]
    if [r["Scenario ID"] for r in doc_tt] != [r["scenario_id"] for r in fix_tt]:
        violations.append("tabletop_scenario_id_mismatch")

    return violations


def replay_consent_expiry_walkthrough(
    repo_root: Path,
    fixture: dict[str, Any],
) -> dict[str, Any]:
    """Replay ST01 consent grant -> revocation before next read -> expiry + redacted audit markers.

    Integrates directly with:
      - services/api/user-data/consent-management/consent_management.py
      - docs/security/e16_wp12_specify_security_audit_records_and_protected_acc.py
      - tests/fixtures/security/audit.json
    """
    cm = _load_module(
        "uad_e19_wp12_consent_management",
        repo_root / "services" / "api" / "user-data" / "consent-management" / "consent_management.py",
    )
    audit_mod = _load_module(
        "uad_e19_wp12_audit_mod",
        repo_root / "docs" / "security" / "e16_wp12_specify_security_audit_records_and_protected_acc.py",
    )
    audit_spec = json.loads(
        (repo_root / "tests" / "fixtures" / "security" / "audit.json").read_text(encoding="utf-8")
    )

    replay = fixture["consent_replay_fixture"]
    grant_data = replay["synthetic_grant"]
    foreign_grant_data = replay["foreign_tenant_active_grant"]
    stale_grant_data = replay["stale_notice_prior_grant"]
    expiry_grant_data = replay["expiry_only_grant"]

    registry = cm.ConsentRegistry(
        [
            cm.Grant(**grant_data),
            cm.Grant(**foreign_grant_data),
        ]
    )
    stale_fallback_registry = cm.ConsentRegistry([cm.Grant(**stale_grant_data)])

    sink = audit_mod.InMemoryAuditSink(audit_spec)
    writer = audit_mod.AuditPrincipal(role="audit_writer_service", actor_id="consent-svc-synthetic")
    tenant_reader = audit_mod.AuditPrincipal(
        role="tenant_audit_reader",
        actor_id="tenant-auditor-synthetic",
        tenant_id=grant_data["tenant_id"],
    )

    # T0: Grant appended to audit_logs
    sink.append(
        writer,
        {
            "event_id": "e1900000-0000-4000-8000-000000000001",
            "schema_version": "1.0.0",
            "retention_class": "audit_logs",
            "event_type": "consent.passive_discovery_granted",
            "operation_domain": "consent",
            "actor_category": "tenant_admin",
            "actor_id": grant_data["actor"],
            "action": "consent.grant_passive_discovery",
            "tenant_scope": {
                "tenant_id": grant_data["tenant_id"],
                "scope_kind": "device",
                "device_id": grant_data["device_id"],
            },
            "outcome": "allowed",
            "observed_at": grant_data["effective_at"],
            "ingested_at": grant_data["effective_at"],
            "ingestion_status": "timely",
            "correlation_id": "corr-e19-wp12-ce-01",
            "source_collection": "user_data",
            "metadata": {
                "grant_id": grant_data["grant_id"],
                "policy_version": replay["policy_version"],
            },
            "operator_metadata": {
                "policy_rule_id": "rule-passive-grant-01",
                "node_region": "synthetic-region-1",
            },
        },
    )

    # T1: Active read allowed
    active_eval = registry.evaluate(
        cm.EvaluationRequest(
            tenant_id=grant_data["tenant_id"],
            purpose="passive_discovery",
            category="hardware",
            policy_version=replay["policy_version"],
            at=replay["read_active_at"],
            device_id=grant_data["device_id"],
        )
    )

    # T2: Revoke BEFORE next read (historical record retained!)
    registry.withdraw(grant_data["grant_id"], replay["revoke_at"])
    sink.append(
        writer,
        {
            "event_id": "e1900000-0000-4000-8000-000000000002",
            "schema_version": "1.0.0",
            "retention_class": "audit_logs",
            "event_type": "consent.passive_discovery_revoked",
            "operation_domain": "consent",
            "actor_category": "tenant_admin",
            "actor_id": grant_data["actor"],
            "action": "consent.revoke_passive_discovery",
            "tenant_scope": {
                "tenant_id": grant_data["tenant_id"],
                "scope_kind": "device",
                "device_id": grant_data["device_id"],
            },
            "outcome": "allowed",
            "observed_at": replay["revoke_at"],
            "ingested_at": replay["revoke_at"],
            "ingestion_status": "timely",
            "correlation_id": "corr-e19-wp12-ce-03",
            "source_collection": "user_data",
            "metadata": {
                "grant_id": grant_data["grant_id"],
                "withdrawn_at": replay["revoke_at"],
            },
        },
    )

    # T3: Read at exact revocation instant -> DENIED (no hidden fallback to foreign tenant or stale notice!)
    boundary_eval = registry.evaluate(
        cm.EvaluationRequest(
            tenant_id=grant_data["tenant_id"],
            purpose="passive_discovery",
            category="hardware",
            policy_version=replay["policy_version"],
            at=replay["read_boundary_at"],
            device_id=grant_data["device_id"],
        )
    )
    sink.append(
        writer,
        {
            "event_id": "e1900000-0000-4000-8000-000000000003",
            "schema_version": "1.0.0",
            "retention_class": "audit_logs",
            "event_type": "consent.execution_denied",
            "operation_domain": "consent",
            "actor_category": "collector_service",
            "actor_id": "collector-synthetic-device-01",
            "action": "consent.authorize_execution",
            "tenant_scope": {
                "tenant_id": grant_data["tenant_id"],
                "scope_kind": "device",
                "device_id": grant_data["device_id"],
            },
            "outcome": "denied",
            "observed_at": replay["read_boundary_at"],
            "ingested_at": replay["read_boundary_at"],
            "ingestion_status": "timely",
            "correlation_id": "corr-e19-wp12-ce-04",
            "source_collection": "user_data",
            "metadata": {
                "denial_reason": boundary_eval.reason,
                "grant_id": grant_data["grant_id"],
                "hidden_fallback_used": False,
            },
        },
    )

    # T4: Post-revoke read -> DENIED; stale prior notice also fails closed (zero hidden fallback)
    post_revoke_eval = registry.evaluate(
        cm.EvaluationRequest(
            tenant_id=grant_data["tenant_id"],
            purpose="passive_discovery",
            category="hardware",
            policy_version=replay["policy_version"],
            at=replay["read_post_revoke_at"],
            device_id=grant_data["device_id"],
        )
    )
    stale_fallback_eval = stale_fallback_registry.evaluate(
        cm.EvaluationRequest(
            tenant_id=grant_data["tenant_id"],
            purpose="passive_discovery",
            category="hardware",
            policy_version=replay["policy_version"],
            at=replay["read_post_revoke_at"],
            device_id=grant_data["device_id"],
        )
    )

    # T5: Separate expiry-only registry
    exp_registry = cm.ConsentRegistry([cm.Grant(**expiry_grant_data)])
    before_expiry_eval = exp_registry.evaluate(
        cm.EvaluationRequest(
            tenant_id=expiry_grant_data["tenant_id"],
            purpose="passive_discovery",
            category="hardware",
            policy_version=replay["policy_version"],
            at=replay["expiry_just_before_at"],
            device_id=expiry_grant_data["device_id"],
        )
    )
    at_expiry_eval = exp_registry.evaluate(
        cm.EvaluationRequest(
            tenant_id=expiry_grant_data["tenant_id"],
            purpose="passive_discovery",
            category="hardware",
            policy_version=replay["policy_version"],
            at=replay["expiry_boundary_at"],
            device_id=expiry_grant_data["device_id"],
        )
    )

    retained_grant = registry.history(grant_data["grant_id"])
    tenant_visible_audit = sink.query(tenant_reader, tenant_id=grant_data["tenant_id"])

    return {
        "active_eval": {
            "decision": active_eval.decision,
            "reason": active_eval.reason,
            "matching_grant_ids": active_eval.evidence["matching_grant_ids"],
            "history_retained": active_eval.evidence["history_retained"],
        },
        "boundary_eval": {
            "decision": boundary_eval.decision,
            "reason": boundary_eval.reason,
            "matching_grant_ids": boundary_eval.evidence["matching_grant_ids"],
            "history_retained": boundary_eval.evidence["history_retained"],
        },
        "post_revoke_eval": {
            "decision": post_revoke_eval.decision,
            "reason": post_revoke_eval.reason,
            "matching_grant_ids": post_revoke_eval.evidence["matching_grant_ids"],
        },
        "stale_fallback_eval": {
            "decision": stale_fallback_eval.decision,
            "reason": stale_fallback_eval.reason,
        },
        "before_expiry_eval": {
            "decision": before_expiry_eval.decision,
            "reason": before_expiry_eval.reason,
        },
        "at_expiry_eval": {
            "decision": at_expiry_eval.decision,
            "reason": at_expiry_eval.reason,
        },
        "retained_grant": {
            "grant_id": retained_grant.grant_id if retained_grant else None,
            "withdrawn_at": retained_grant.withdrawn_at if retained_grant else None,
        },
        "tenant_visible_audit": tenant_visible_audit,
    }


def run_defensive_tabletop_scenarios(
    repo_root: Path,
    fixture: dict[str, Any],
) -> dict[str, Any]:
    """Execute all 6 defensive tabletop scenarios offline using synthetic tokens."""
    results: dict[str, Any] = {}

    # TT-01 & TT-02: Consent revocation and expiry replay
    ce_res = replay_consent_expiry_walkthrough(repo_root, fixture)
    results["TT-01-CONSENT-REVOKED-BEFORE-READ"] = {
        "allowed_before_revoke": ce_res["active_eval"]["decision"] == "allowed",
        "denied_at_boundary": ce_res["boundary_eval"]["decision"] == "denied",
        "reason": ce_res["boundary_eval"]["reason"],
        "foreign_grant_absent": (
            fixture["consent_replay_fixture"]["foreign_tenant_active_grant"]["grant_id"]
            not in ce_res["boundary_eval"]["matching_grant_ids"]
        ),
        "retained_withdrawn_at": ce_res["retained_grant"]["withdrawn_at"],
    }
    results["TT-02-CONSENT-EXPIRED-BOUNDARY"] = {
        "allowed_just_before_expiry": ce_res["before_expiry_eval"]["decision"] == "allowed",
        "denied_at_expiry": ce_res["at_expiry_eval"]["decision"] == "denied",
        "reason": ce_res["at_expiry_eval"]["reason"],
    }

    # TT-03: Passive discovery never authorizes compute execution
    e16_consent = _load_module(
        "uad_e19_wp12_e16_consent",
        repo_root / "docs" / "security" / "e16_wp07_bind_collection_and_execution_to_explicit_consen.py",
    )
    e16_consent_fixture = json.loads(
        (repo_root / "tests" / "fixtures" / "security" / "consent.json").read_text(encoding="utf-8")
    )
    tenant_a = fixture["tenants"]["tenant_a"]
    device_a = fixture["devices"]["device_a"]
    passive_only_record = e16_consent.ConsentRecord(
        consent_id="c1900000-0000-4000-8000-000000000001",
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
    store = e16_consent.UserDataConsentStore([passive_only_record])
    boundary = e16_consent.FakeExecutionBoundary()
    coordinator = e16_consent.ConsentEnforcedCoordinator(store=store, execution_boundary=boundary)
    task = e16_consent.WorkloadTask(
        task_id="task-tt03-synthetic",
        tenant_id=tenant_a,
        device_id=device_a,
        source_family="boinc",
        operation="fetch_work",
        policy_version="notice-2026-06",
        requested_resources={"cpu_percent": 10, "gpu_percent": 0, "memory_mb": 256, "on_battery": False, "duration_seconds": 60},
        queued_at="2026-06-15T11:55:00Z",
    )
    coordinator.enqueue_workload(task)
    dispatch_decision = coordinator.dispatch_pending(at="2026-06-15T12:00:00Z")[0]
    results["TT-03-PASSIVE-TO-COMPUTE-BLOCKED"] = {
        "decision": dispatch_decision.decision,
        "reason": dispatch_decision.reason,
        "dispatched": dispatch_decision.dispatched,
        "execution_call_count": boundary.call_count,
    }

    # TT-04: Cross-tenant token probe using TenantScope + assert_client_tenant_matches
    if str(repo_root) not in sys.path:
        sys.path.insert(0, str(repo_root))
    tenant_scope_mod = _load_module(
        "uad_e19_wp12_tenant_scope",
        repo_root / "services" / "api" / "isolation" / "tenant" / "tenant_scope.py",
    )

    class _FakePrincipal:
        def __init__(self, tenant_id: str) -> None:
            self.tenant_id = tenant_id

    scope_b = tenant_scope_mod.TenantScope.from_principal(
        _FakePrincipal(fixture["tenants"]["tenant_b"])
    )
    mismatch_code = None
    mismatch_problem: dict[str, Any] = {}
    try:
        tenant_scope_mod.assert_client_tenant_matches(scope_b, fixture["tenants"]["tenant_a"])
    except tenant_scope_mod.ScopeError as exc:
        mismatch_code = exc.code
        mismatch_problem = exc.to_problem(request_id="req-tt04-synthetic")
    results["TT-04-CROSS-TENANT-TOKEN-PROBE"] = {
        "bound_tenant": scope_b.tenant_id,
        "error_code": mismatch_code,
        "problem_details": mismatch_problem.get("details"),
        "contains_tenant_a_leak": fixture["tenants"]["tenant_a"] in json.dumps(mismatch_problem),
    }

    # TT-05: Credential rotation grace, boundary expiry, revocation, and [REDACTED] lease
    secrets_mod = _load_module(
        "uad_e19_wp12_secrets_mod",
        repo_root / "docs" / "security" / "e16_wp11_specify_secret_issuance_storage_and_rotation.py",
    )
    secrets_fixture = json.loads(
        (repo_root / "tests" / "fixtures" / "security" / "secrets.json").read_text(encoding="utf-8")
    )
    drill = fixture["rotation_drill_fixture"]
    secret_classes = {item["secret_class"]: item for item in secrets_fixture["secret_classes"]}
    resolver = secrets_mod.MockSecretResolver(
        records=[
            {
                "secret_ref": drill["secret_ref_base"],
                "secret_class": drill["secret_class"],
                "environment": drill["environment"],
                "allowed_roles": [drill["caller_role"]],
                "tenant_id": drill["tenant_id"],
                "device_id": drill["device_id"],
                "versions": drill["versions"],
            }
        ],
        secret_classes=secret_classes,
    )
    grace_lease = resolver.resolve(
        secret_ref=f"{drill['secret_ref_base']}#v2026-05-01",
        caller_role=drill["caller_role"],
        caller_environment=drill["environment"],
        caller_tenant_id=drill["tenant_id"],
        caller_device_id=drill["device_id"],
        at=drill["within_grace_at"],
        purpose="verify_only",
    )
    grace_expired_code = None
    try:
        resolver.resolve(
            secret_ref=f"{drill['secret_ref_base']}#v2026-05-01",
            caller_role=drill["caller_role"],
            caller_environment=drill["environment"],
            caller_tenant_id=drill["tenant_id"],
            caller_device_id=drill["device_id"],
            at=drill["grace_expired_at"],
            purpose="verify_only",
        )
    except secrets_mod.SecretResolutionError as exc:
        grace_expired_code = exc.reason_code.value

    revoked_code = None
    try:
        resolver.resolve(
            secret_ref=f"{drill['secret_ref_base']}#v2026-04-01",
            caller_role=drill["caller_role"],
            caller_environment=drill["environment"],
            caller_tenant_id=drill["tenant_id"],
            caller_device_id=drill["device_id"],
            at=drill["within_grace_at"],
            purpose="runtime",
        )
    except secrets_mod.SecretResolutionError as exc:
        revoked_code = exc.reason_code.value

    results["TT-05-CREDENTIAL-ROTATION-GRACE-AND-REVOKE"] = {
        "grace_receipt": grace_lease.to_receipt(),
        "grace_expired_code": grace_expired_code,
        "revoked_code": revoked_code,
    }

    # TT-06: Suspected leak containment & redaction rejection in audit sink
    audit_mod = _load_module(
        "uad_e19_wp12_audit_mod",
        repo_root / "docs" / "security" / "e16_wp12_specify_security_audit_records_and_protected_acc.py",
    )
    audit_spec = json.loads(
        (repo_root / "tests" / "fixtures" / "security" / "audit.json").read_text(encoding="utf-8")
    )
    sink = audit_mod.InMemoryAuditSink(audit_spec)
    writer = audit_mod.AuditPrincipal(role="audit_writer_service", actor_id="ir-svc-synthetic")
    leak_rejected_code = None
    try:
        sink.append(
            writer,
            {
                "event_id": "e1900000-0000-4000-8000-000000000099",
                "schema_version": "1.0.0",
                "retention_class": "audit_logs",
                "event_type": "auth.credential_revoked",
                "operation_domain": "authentication",
                "actor_category": "platform_operator",
                "actor_id": "synthetic-ir-responder",
                "action": "auth.revoke_credential",
                "tenant_scope": {
                    "tenant_id": tenant_a,
                    "scope_kind": "device",
                    "device_id": device_a,
                },
                "outcome": "allowed",
                "observed_at": "2026-06-15T12:00:00Z",
                "ingested_at": "2026-06-15T12:00:01Z",
                "ingestion_status": "timely",
                "correlation_id": "corr-e19-wp12-tt06",
                "source_collection": "user_data",
                "metadata": {
                    "api_key": "placeholder-exposed-token-example-tt06",
                },
            },
        )
    except audit_mod.AuditError as exc:
        leak_rejected_code = exc.code.value

    results["TT-06-SUSPECTED-LEAK-CONTAINMENT-AND-REDACTION"] = {
        "leak_rejected_code": leak_rejected_code,
        "stored_count_after_rejection": len(sink._events_by_id),
        "consent_fixture_loaded": bool(e16_consent_fixture),
    }

    return results


def validate_guide_deliverable(
    repo_root: Path,
    doc_text: str,
    fixture: dict[str, Any],
) -> list[str]:
    """Run all static parity, ownership, placeholder, and digest validations."""
    violations: list[str] = []
    violations.extend(verify_pinned_inputs(repo_root, fixture))
    violations.extend(verify_doc_parity(doc_text, fixture))
    violations.extend(validate_sensitive_access_paths(fixture.get("sensitive_access_paths", [])))
    violations.extend(
        validate_rotation_placeholders(fixture.get("credential_rotation_instructions", []))
    )
    return violations
