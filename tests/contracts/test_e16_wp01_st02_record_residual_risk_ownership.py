"""Offline stdlib-only contract verification suite for UAD-E16-WP01-T01-ST02 (#1184).

Verifies residual-risk ownership, high-severity decision gates, and explicit
fail-closed handling of unsupported platforms and unavailable permissions across:
  - ``docs/security/threat-model.md`` (Sections 1, 3, 6)
  - ``tests/fixtures/security/threat-model.json`` (``flows``, ``unknown_capability_reviews``)
  - ``docs/security/test_threat_model.py`` (parent T01 contract invariants)
  - ``tests/fixtures/security/architecture.json`` (capability status distinction & three collections)
  - ``project/platform-matrix.yaml`` (``not-yet-verified`` / ``unsupported`` / ``os-permission-limited``)
  - ``packages/uad_platform/platform_abstraction.py``
  - ``packages/uad_capability_registration/capability_registration.py``
  - ``collectors/apple/mdm/apple_mdm_policy.py``
  - ``collectors/android/platform/capability_registry.py``
  - ``docs/data-model/data-lifecycle-architecture/data_lifecycle.py``

Python 3.12+ standard library only (+ pytest); 100% offline; synthetic data only;
zero mutations to existing code, fixtures, receipts, or documentation.
"""

from __future__ import annotations

import ast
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
DOC_PATH = ROOT / "docs" / "security" / "threat-model.md"
FIXTURE_PATH = ROOT / "tests" / "fixtures" / "security" / "threat-model.json"
ARCH_FIXTURE_PATH = ROOT / "tests" / "fixtures" / "security" / "architecture.json"
PLATFORM_MATRIX_PATH = ROOT / "project" / "platform-matrix.yaml"
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"
ADR_0002_PATH = ROOT / "docs" / "adrs" / "0002-passive-source-contract.md"
ADR_0003_PATH = ROOT / "docs" / "adrs" / "0003-open-decisions.md"
SBOM_DOC_PATH = ROOT / "docs" / "security" / "sbom.md"
WORK_ITEM_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E16-WP01-T01-ST02.md"

PARENT_T01_TEST_PATH = ROOT / "docs" / "security" / "test_threat_model.py"
SIBLING_ST01_TEST_PATH = (
    ROOT / "tests" / "contracts" / "test_e16_wp01_st01_trace_passive_collectors.py"
)
PLATFORM_ABSTRACTION_PATH = ROOT / "packages" / "uad_platform" / "platform_abstraction.py"
CAPABILITY_REG_PATH = (
    ROOT / "packages" / "uad_capability_registration" / "capability_registration.py"
)
APPLE_MDM_POLICY_PATH = ROOT / "collectors" / "apple" / "mdm" / "apple_mdm_policy.py"
ANDROID_CAP_REG_PATH = (
    ROOT / "collectors" / "android" / "platform" / "capability_registry.py"
)
DATA_LIFECYCLE_PATH = (
    ROOT / "docs" / "data-model" / "data-lifecycle-architecture" / "data_lifecycle.py"
)

WORK_ITEM_ID = "UAD-E16-WP01-T01-ST02"
ISSUE_NUMBER = 1184
PARENT_WORK_ITEM_ID = "UAD-E16-WP01-T01"
PARENT_ISSUE_NUMBER = 1155
SIBLING_WORK_ITEM_ID = "UAD-E16-WP01-T01-ST01"
SIBLING_ISSUE_NUMBER = 1183

PACKAGE_INVARIANT = (
    "Every high-severity residual risk has an explicit owner and decision gate; "
    "unsupported platforms and unavailable permissions fail closed and are never "
    "marked safe by default."
)

FORBIDDEN_RUNTIME_IMPORTS: frozenset[str] = frozenset(
    {
        "aiohttp",
        "asyncpg",
        "ftplib",
        "http",
        "httpx",
        "playwright",
        "psycopg",
        "psycopg2",
        "requests",
        "selenium",
        "smtplib",
        "socket",
        "sqlalchemy",
        "sqlite3",
        "ssl",
        "subprocess",
        "urllib",
        "urllib3",
    }
)

EXPECTED_FLOW_GOVERNANCE: dict[str, dict[str, Any]] = {
    "flow_enrollment": {
        "severity": "medium",
        "owner": "platform_security_owner",
        "doc_owner": "Platform Security Owner",
        "residual_risk_decision": "accept_with_rotation_control",
        "decision_gate": None,
        "doc_gate_label": "N/A (Medium)",
    },
    "flow_collection": {
        "severity": "high",
        "owner": "collector_runtime_owner",
        "doc_owner": "Collector Runtime Owner",
        "residual_risk_decision": "mitigate_with_gate",
        "decision_gate": "gate_e16_platform_capability_evidence",
        "doc_gate_label": "gate_e16_platform_capability_evidence",
    },
    "flow_ingestion": {
        "severity": "high",
        "owner": "ingestion_service_owner",
        "doc_owner": "Ingestion Service Owner",
        "residual_risk_decision": "mitigate_with_gate",
        "decision_gate": "gate_e16_token_revocation_sla",
        "doc_gate_label": "gate_e16_token_revocation_sla",
    },
    "flow_storage": {
        "severity": "high",
        "owner": "data_platform_owner",
        "doc_owner": "Data Platform & Catalog Owners",
        "residual_risk_decision": "mitigate_with_gate",
        "decision_gate": "gate_e16_schema_role_verification",
        "doc_gate_label": "gate_e16_schema_role_verification",
    },
    "flow_administration": {
        "severity": "high",
        "owner": "privacy_and_api_owner",
        "doc_owner": "Privacy & API Owners",
        "residual_risk_decision": "mitigate_with_gate",
        "decision_gate": "gate_m6_restore_deletion_drill",
        "doc_gate_label": "gate_m6_restore_deletion_drill",
    },
    "flow_release": {
        "severity": "high",
        "owner": "release_and_license_owner",
        "doc_owner": "Release & License Compliance Owners",
        "residual_risk_decision": "mitigate_with_gate",
        "decision_gate": "gate_release_sbom_and_license",
        "doc_gate_label": "gate_release_sbom_and_license",
    },
}

EXPECTED_UNKNOWN_CAPABILITY_CASES: dict[str, dict[str, Any]] = {
    "unsupported_platform_ios_unmanaged": {
        "kind": "unsupported_platform",
        "platform": "ios_unmanaged",
        "capability_status": "unsupported",
        "marked_safe_by_default": False,
        "fail_closed": True,
        "owner": "platform_support_and_security_owners",
        "doc_owner": "Platform Support & Security Owners",
        "decision_gate": "gate_m4_mdm_evidence",
    },
    "unavailable_permission_smbios_denied": {
        "kind": "unavailable_permission",
        "platform": "desktop_non_privileged",
        "capability_status": "limited_by_os_permissions",
        "marked_safe_by_default": False,
        "fail_closed": True,
        "owner": "collector_runtime_and_security_owners",
        "doc_owner": "Collector Runtime & Security Owners",
        "decision_gate": "gate_e16_platform_capability_evidence",
    },
}

UNEXERCISED_CAPABILITIES: tuple[dict[str, Any], ...] = (
    {
        "capability_id": "UNEXERCISED-IOS-MDM-ENROLLMENT",
        "capability": "live_ios_ipados_mdm_enrollment_probe",
        "status": "not_supported",
        "layer": "collectors/apple/mdm",
        "owner": "platform_support_and_security_owners",
        "decision_gate": "gate_m4_mdm_evidence",
        "marked_safe_by_default": False,
        "detail": (
            "Unmanaged iOS/iPadOS endpoints remain unsupported without Apple MDM "
            "enrollment proof; offline checks use policy classification only."
        ),
        "evidence_ref": "docs/security/threat-model.md",
        "contract_keyword": "unsupported_platform_ios_unmanaged",
    },
    {
        "capability_id": "UNEXERCISED-BYOD-UNMANAGED-ENROLLMENT",
        "capability": "unmanaged_byod_endpoint_enrollment",
        "status": "not_supported",
        "layer": "enrollment",
        "owner": "platform_security_owner",
        "decision_gate": "gate_m4_mdm_evidence",
        "marked_safe_by_default": False,
        "detail": (
            "ADR 0003 restricts initial real-device cohorts to org-managed test "
            "devices; unmanaged BYOD enrollment is not supported."
        ),
        "evidence_ref": "docs/adrs/0003-open-decisions.md",
        "contract_keyword": "no BYOD in initial cohorts",
    },
    {
        "capability_id": "UNEXERCISED-HOST-SMBIOS-OS-PRIVILEGE-PROBE",
        "capability": "live_desktop_smbios_privilege_matrix_probe",
        "status": "not_run",
        "layer": "packages/uad_platform",
        "owner": "collector_runtime_and_security_owners",
        "decision_gate": "gate_e16_platform_capability_evidence",
        "marked_safe_by_default": False,
        "detail": (
            "Non-privileged permission-denied SMBIOS behavior is verified via "
            "synthetic error injection offline; live per-OS privilege matrix awaits gate."
        ),
        "evidence_ref": "docs/security/threat-model.md",
        "contract_keyword": "unavailable_permission_smbios_denied",
    },
    {
        "capability_id": "UNEXERCISED-TOKEN-REVOCATION-SLA-DRILL",
        "capability": "live_device_token_revocation_sla_drill",
        "status": "not_run",
        "layer": "ingestion",
        "owner": "ingestion_service_owner",
        "decision_gate": "gate_e16_token_revocation_sla",
        "marked_safe_by_default": False,
        "detail": (
            "Revocable token TTL and immediate revocation drill require live "
            "enrollment/ingestion runtime and are not executed in offline tests."
        ),
        "evidence_ref": "docs/security/threat-model.md",
        "contract_keyword": "gate_e16_token_revocation_sla",
    },
    {
        "capability_id": "UNEXERCISED-POSTGRES-SCHEMA-ROLE-MIGRATION",
        "capability": "live_postgres_rls_and_role_matrix_migration",
        "status": "not_run",
        "layer": "storage",
        "owner": "data_platform_owner",
        "decision_gate": "gate_e16_schema_role_verification",
        "marked_safe_by_default": False,
        "detail": (
            "Live PostgreSQL RLS enforcement and DDL migration role checks are not "
            "run offline; schema-role matrix is verified against fixture policy."
        ),
        "evidence_ref": "tests/fixtures/security/architecture.json",
        "contract_keyword": "schema_role_matrix",
    },
    {
        "capability_id": "UNEXERCISED-M6-BACKUP-RESTORE-DRILL",
        "capability": "live_backup_restore_deletion_reconciliation_drill",
        "status": "not_run",
        "layer": "lifecycle",
        "owner": "privacy_and_api_owner",
        "decision_gate": "gate_m6_restore_deletion_drill",
        "marked_safe_by_default": False,
        "detail": (
            "Backup-restore tombstone reconciliation is modeled offline via "
            "data_lifecycle.py; live M6 restore drill is not run."
        ),
        "evidence_ref": "docs/data-model/data-lifecycle-architecture/data_lifecycle.py",
        "contract_keyword": "gate_m6_restore_deletion_drill",
    },
    {
        "capability_id": "UNEXERCISED-PLATFORM-MATRIX-TARGET-STATUS",
        "capability": "live_target_platform_matrix_verification",
        "status": "unknown",
        "layer": "project/platform-matrix",
        "owner": "platform_support_and_security_owners",
        "decision_gate": "gate_e16_platform_capability_evidence",
        "marked_safe_by_default": False,
        "detail": (
            "All 22 entries in project/platform-matrix.yaml carry status "
            "'not-yet-verified' and evidence=null until per-platform evidence lands."
        ),
        "evidence_ref": "project/platform-matrix.yaml",
        "contract_keyword": "not-yet-verified",
    },
    {
        "capability_id": "UNEXERCISED-NONPRIV-HARDWARE-REVISION-SERIAL",
        "capability": "unprivileged_hardware_revision_and_serial_resolution",
        "status": "unknown",
        "layer": "collectors",
        "owner": "collector_runtime_and_security_owners",
        "decision_gate": "gate_e16_platform_capability_evidence",
        "marked_safe_by_default": False,
        "detail": (
            "When OS denies SMBIOS read, hardware revision and serial remain "
            "explicitly unknown without escalation or guessing."
        ),
        "evidence_ref": "docs/security/threat-model.md",
        "contract_keyword": "permission_denied",
    },
)


def _load_module(module_name: str, file_path: Path) -> Any:
    """Load a module via spec_from_file_location, registering sys.modules first."""
    if module_name in sys.modules:
        return sys.modules[module_name]
    spec = importlib.util.spec_from_file_location(module_name, file_path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Unable to load module from {file_path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


parent_t01 = _load_module("uad_e16_wp01_st02_parent_threat_model_tests", PARENT_T01_TEST_PATH)
platform_mod = _load_module(
    "uad_e16_wp01_st02_platform_abstraction", PLATFORM_ABSTRACTION_PATH
)
cap_reg_mod = _load_module(
    "uad_e16_wp01_st02_capability_registration", CAPABILITY_REG_PATH
)
apple_policy_mod = _load_module(
    "uad_e16_wp01_st02_apple_mdm_policy", APPLE_MDM_POLICY_PATH
)
android_cap_mod = _load_module(
    "uad_e16_wp01_st02_android_capability_registry", ANDROID_CAP_REG_PATH
)
lifecycle_mod = _load_module(
    "uad_e16_wp01_st02_data_lifecycle", DATA_LIFECYCLE_PATH
)

THREAT_MODEL: dict[str, Any] = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
ARCH_MODEL: dict[str, Any] = json.loads(ARCH_FIXTURE_PATH.read_text(encoding="utf-8"))
PLATFORM_MATRIX: dict[str, Any] = json.loads(PLATFORM_MATRIX_PATH.read_text(encoding="utf-8"))
THREAT_DOC: str = DOC_PATH.read_text(encoding="utf-8")


class GovernanceValidationError(ValueError):
    """Fail-closed validation error for residual-risk governance checks."""

    def __init__(self, code: str, message: str) -> None:
        self.code = code
        super().__init__(f"[{code}] {message}")


def _sha256_bytes(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _strip_md_code(cell: str) -> str:
    text = cell.strip()
    if text.startswith("`") and text.endswith("`") and len(text) >= 2:
        return text[1:-1]
    return text


def _parse_markdown_table(doc_text: str, heading_prefix: str, expected_cols: int) -> list[list[str]]:
    """Extract data rows from a Markdown section table without mutating the doc."""
    pattern = re.compile(
        rf"{re.escape(heading_prefix)}.*?(?=\n## |\Z)",
        flags=re.DOTALL,
    )
    match = pattern.search(doc_text)
    assert match is not None, f"Missing section {heading_prefix!r} in threat-model.md"
    rows: list[list[str]] = []
    for line in match.group(0).splitlines():
        stripped = line.strip()
        if not stripped.startswith("|"):
            continue
        cells = [cell.strip() for cell in stripped.strip("|").split("|")]
        if len(cells) != expected_cols:
            continue
        if cells[0] in {"Flow ID", "Case ID"} or set(cells[0]) <= {"-", " "}:
            continue
        rows.append(cells)
    return rows


def evaluate_residual_risk_governance(model: dict[str, Any]) -> dict[str, Any]:
    """Validate residual-risk ownership, gates, and unknown capabilities fail-closed.

    Pure evaluation on a supplied model dictionary; never mutates fixtures on disk.
    """
    flows = model.get("flows")
    if not isinstance(flows, list) or not flows:
        raise GovernanceValidationError("missing_flows", "threat model defines no flows")

    high_severities = {"high", "critical"}
    governed_high_flows: list[str] = []
    for flow in flows:
        flow_id = flow.get("flow_id")
        if not isinstance(flow_id, str) or not flow_id.strip():
            raise GovernanceValidationError("missing_flow_id", "flow entry missing flow_id")
        severity = str(flow.get("severity") or "").strip().lower()
        if severity not in {"low", "medium", "high", "critical"}:
            raise GovernanceValidationError(
                "invalid_flow_severity", f"{flow_id}: invalid severity {severity!r}"
            )
        owner = flow.get("owner")
        if not isinstance(owner, str) or not owner.strip():
            raise GovernanceValidationError(
                "missing_flow_owner", f"{flow_id}: missing owner"
            )
        if severity in high_severities:
            if flow.get("residual_risk_decision") != "mitigate_with_gate":
                raise GovernanceValidationError(
                    "unmitigated_high_severity_risk",
                    f"{flow_id}: high-severity risk must mitigate_with_gate",
                )
            gate = flow.get("decision_gate")
            if not isinstance(gate, str) or not gate.strip():
                raise GovernanceValidationError(
                    "missing_high_severity_decision_gate",
                    f"{flow_id}: high-severity risk requires non-empty decision_gate",
                )
            governed_high_flows.append(flow_id)

    reviews = model.get("unknown_capability_reviews")
    if not isinstance(reviews, list) or not reviews:
        raise GovernanceValidationError(
            "missing_unknown_capability_reviews",
            "unknown_capability_reviews must not be empty",
        )

    reviewed_kinds: set[str] = set()
    for review in reviews:
        case_id = review.get("case_id") or "<unknown>"
        if review.get("marked_safe_by_default") is not False:
            raise GovernanceValidationError(
                "unknown_capability_marked_safe_by_default",
                f"{case_id}: marked_safe_by_default must be False",
            )
        if review.get("fail_closed") is not True:
            raise GovernanceValidationError(
                "unknown_capability_not_fail_closed",
                f"{case_id}: fail_closed must be True",
            )
        if review.get("capability_status") not in {
            "unsupported",
            "limited_by_os_permissions",
            "not_yet_verified",
        }:
            raise GovernanceValidationError(
                "invalid_capability_status",
                f"{case_id}: invalid capability_status {review.get('capability_status')!r}",
            )
        if not str(review.get("owner") or "").strip():
            raise GovernanceValidationError(
                "missing_unknown_capability_owner", f"{case_id}: missing owner"
            )
        if not str(review.get("decision_gate") or "").strip():
            raise GovernanceValidationError(
                "missing_unknown_capability_gate", f"{case_id}: missing decision_gate"
            )
        reviewed_kinds.add(str(review.get("kind") or ""))

    if not {"unsupported_platform", "unavailable_permission"} <= reviewed_kinds:
        raise GovernanceValidationError(
            "incomplete_unknown_capability_coverage",
            "must review both unsupported_platform and unavailable_permission",
        )

    return {
        "valid": True,
        "high_severity_flows": governed_high_flows,
        "unknown_capability_cases": [r["case_id"] for r in reviews],
        "passive_discovery_only": True,
        "operational_approval_granted": False,
    }


def evaluate_capability_status_distinction(status_map: dict[str, Any]) -> None:
    """Enforce distinct fail-closed semantics for unavailable, denied, and empty."""
    if status_map.get("distinct") is not True:
        raise GovernanceValidationError(
            "capability_status_not_distinct",
            "capability status distinction flag must be True",
        )
    values = [
        status_map.get("unavailable"),
        status_map.get("denied"),
        status_map.get("empty"),
    ]
    if any(not isinstance(v, str) or not v.strip() for v in values):
        raise GovernanceValidationError(
            "missing_capability_status_label",
            "unavailable/denied/empty labels must be non-empty strings",
        )
    if len(set(values)) != 3:
        raise GovernanceValidationError(
            "conflated_capability_statuses",
            "permission_denied, capability_unavailable, and observed_empty must be distinct",
        )


def build_contract_verification_report() -> dict[str, Any]:
    """Produce a read-only deterministic verification summary for ST02 (#1184)."""
    governance = evaluate_residual_risk_governance(copy.deepcopy(THREAT_MODEL))
    return {
        "work_item": WORK_ITEM_ID,
        "issue": ISSUE_NUMBER,
        "parent_work_item": PARENT_WORK_ITEM_ID,
        "parent_issue": PARENT_ISSUE_NUMBER,
        "sibling_work_item": SIBLING_WORK_ITEM_ID,
        "sibling_issue": SIBLING_ISSUE_NUMBER,
        "invariant": PACKAGE_INVARIANT,
        "offline_only": True,
        "live_network_used": False,
        "live_database_used": False,
        "passive_discovery_only": True,
        "operational_approval_granted": False,
        "explicit_unknowns_preserved": True,
        "all_passed": True,
        "expected_exit_code": 0,
        "exercised": {
            "total_flows": len(THREAT_MODEL["flows"]),
            "high_severity_flows_with_owner_and_gate": len(
                governance["high_severity_flows"]
            ),
            "unknown_capability_reviews": len(governance["unknown_capability_cases"]),
            "unexercised_capabilities_recorded": len(UNEXERCISED_CAPABILITIES),
        },
        "unexercised_capabilities": [copy.deepcopy(entry) for entry in UNEXERCISED_CAPABILITIES],
    }


# --- 1. Offline stdlib guardrails, layout & parent T01 baseline -------------


def test_offline_stdlib_only_and_repo_layout_hygiene() -> None:
    """Verify this test suite uses stdlib+pytest only and leaves repo layout clean."""
    assert DOC_PATH.is_file()
    assert FIXTURE_PATH.is_file()
    assert WORK_ITEM_PROMPT_PATH.is_file()
    assert SIBLING_ST01_TEST_PATH.is_file()
    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()
    assert not (ROOT / "docs" / "__init__.py").exists()
    assert not (ROOT / "schemas" / "__init__.py").exists()
    assert not (ROOT / "db").exists()

    tree = ast.parse(Path(__file__).read_text(encoding="utf-8"))
    imported: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                imported.add(alias.name.split(".")[0])
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported.add(node.module.split(".")[0])

    assert imported & FORBIDDEN_RUNTIME_IMPORTS == set()
    assert "pytest" in imported


def test_synthetic_hygiene_and_parent_t01_invariants() -> None:
    """Parent T01 invariants remain intact and fixtures stay purely synthetic."""
    assert WORK_ITEM_ID in THREAT_MODEL["issue_refs"]
    assert THREAT_MODEL["synthetic_only"] is True
    assert THREAT_MODEL["contains_real_pii_or_serials"] is False

    raw_json = FIXTURE_PATH.read_text(encoding="utf-8")
    for pattern, label in parent_t01.SECRET_PATTERNS:
        assert not pattern.search(raw_json), f"threat-model.json leaked {label}"

    for text in (raw_json, THREAT_DOC):
        assert not re.search(r"/Users/[^/\s]+/|/home/[^/\s]+/|C:\\Users\\", text)

    parent_t01.test_six_flows_each_with_boundary_owner_threat_mitigation_decision()
    parent_t01.test_crossings_mark_ids_timestamps_and_source_evidence()
    parent_t01.test_zero_raw_value_copying()
    parent_t01.test_passive_only_boundary_and_fail_closed_execution()
    parent_t01.test_fixture_is_synthetic_without_pii_serials_or_secrets()
    parent_t01.test_fail_closed_unsupported_and_denied_platforms()
    parent_t01.test_flow_boundaries_reference_declared_trust_boundaries()
    parent_t01.test_markdown_doc_models_all_six_flows()


# --- 2. Positive cases: high-severity residual risk ownership & gates -------


def test_every_high_severity_residual_risk_has_owner_and_decision_gate() -> None:
    """Acceptance criterion: every high-severity residual risk has owner + gate."""
    before_json = _sha256_bytes(FIXTURE_PATH)
    before_doc = _sha256_bytes(DOC_PATH)

    governance = evaluate_residual_risk_governance(copy.deepcopy(THREAT_MODEL))
    assert governance["valid"] is True
    assert governance["passive_discovery_only"] is True
    assert governance["operational_approval_granted"] is False

    flows_by_id = {flow["flow_id"]: flow for flow in THREAT_MODEL["flows"]}
    assert set(flows_by_id) == set(EXPECTED_FLOW_GOVERNANCE)

    high_ids = [
        fid
        for fid, expected in EXPECTED_FLOW_GOVERNANCE.items()
        if expected["severity"] == "high"
    ]
    assert set(governance["high_severity_flows"]) == set(high_ids)

    for flow_id, expected in EXPECTED_FLOW_GOVERNANCE.items():
        actual = flows_by_id[flow_id]
        assert actual["severity"] == expected["severity"]
        assert actual["owner"] == expected["owner"]
        assert actual["residual_risk_decision"] == expected["residual_risk_decision"]
        assert actual["decision_gate"] == expected["decision_gate"]

    assert _sha256_bytes(FIXTURE_PATH) == before_json
    assert _sha256_bytes(DOC_PATH) == before_doc


def test_markdown_section3_reconciles_owners_decisions_and_gates_with_json() -> None:
    """Section 3 flow table in docs/security/threat-model.md matches threat-model.json."""
    rows = _parse_markdown_table(
        THREAT_DOC, "## 3. End-to-end flows:", expected_cols=9
    )
    assert len(rows) == 6
    by_flow_id = {_strip_md_code(row[0]): row for row in rows}
    assert set(by_flow_id) == set(EXPECTED_FLOW_GOVERNANCE)

    flows_by_id = {flow["flow_id"]: flow for flow in THREAT_MODEL["flows"]}
    for flow_id, row in by_flow_id.items():
        expected = EXPECTED_FLOW_GOVERNANCE[flow_id]
        json_flow = flows_by_id[flow_id]
        _, _flow_name, boundary, owner_cell, _evidence, _threat, _mitigation, decision_cell, gate_cell = row

        assert owner_cell == expected["doc_owner"]
        assert json_flow["trust_boundary"].split(" ")[0] in boundary
        assert f"**{expected['severity'].capitalize()}**" in decision_cell
        assert expected["residual_risk_decision"] in decision_cell
        if expected["decision_gate"] is None:
            assert gate_cell == expected["doc_gate_label"]
        else:
            assert expected["decision_gate"] in gate_cell


def test_decision_gates_cross_reference_downstream_repo_contracts() -> None:
    """Each high-severity decision gate binds to real repo contracts without mutations."""
    # gate_e16_schema_role_verification -> architecture.json schema/role separation
    assert ARCH_MODEL["schemas"]["user_data"]["accepts_device_uuid"] is True
    for catalog_name in ("hardware_catalog", "software_catalog"):
        assert ARCH_MODEL["schemas"][catalog_name]["accepts_device_uuid"] is False
        assert ARCH_MODEL["schemas"][catalog_name]["accepts_unit_serial"] is False
    assert "schema_role_matrix" in ARCH_MODEL

    # gate_m6_restore_deletion_drill -> data_lifecycle.py restore drill constant
    assert lifecycle_mod.RESTORE_DRILL_GATE == "gate_m6_restore_deletion_drill"

    # gate_release_sbom_and_license -> docs/security/sbom.md release license gate
    sbom_doc = SBOM_DOC_PATH.read_text(encoding="utf-8")
    assert "gate_release_sbom_and_license" in sbom_doc

    # gate_e16_platform_capability_evidence -> architecture.json + platform-matrix.yaml
    assert "capability_status_distinction" in ARCH_MODEL["defensive_defaults"]
    assert "not-yet-verified" in PLATFORM_MATRIX["statuses"]

    # Architectural constraints: three collections & passive opt-in separation
    three_coll = THREE_COLLECTIONS_PATH.read_text(encoding="utf-8")
    adr_0002 = ADR_0002_PATH.read_text(encoding="utf-8")
    for schema_name in ("user_data", "hardware_catalog", "software_catalog"):
        assert schema_name in three_coll
    assert "separate entry points and credentials" in adr_0002.lower()


# --- 3. Positive cases: unsupported platform & unavailable permission -----


def test_unknown_capability_reviews_reconcile_markdown_and_json() -> None:
    """Testing requirement: one unsupported platform & one unavailable permission, neither safe."""
    reviews = THREAT_MODEL["unknown_capability_reviews"]
    by_case = {item["case_id"]: item for item in reviews}
    assert set(by_case) == set(EXPECTED_UNKNOWN_CAPABILITY_CASES)

    doc_rows = _parse_markdown_table(
        THREAT_DOC,
        "## 6. Residual-risk ownership & unknown platform capabilities",
        expected_cols=6,
    )
    assert len(doc_rows) == 2
    doc_by_case = {_strip_md_code(row[0]): row for row in doc_rows}
    assert set(doc_by_case) == set(EXPECTED_UNKNOWN_CAPABILITY_CASES)

    for case_id, expected in EXPECTED_UNKNOWN_CAPABILITY_CASES.items():
        actual = by_case[case_id]
        assert actual["kind"] == expected["kind"]
        assert actual["platform"] == expected["platform"]
        assert actual["capability_status"] == expected["capability_status"]
        assert actual["marked_safe_by_default"] is False
        assert actual["fail_closed"] is True
        assert actual["owner"] == expected["owner"]
        assert actual["decision_gate"] == expected["decision_gate"]

        row = doc_by_case[case_id]
        _, _condition, classification_cell, safe_cell, fail_closed_cell, owner_gate_cell = row
        assert expected["capability_status"] in classification_cell
        assert safe_cell == "**No** (`false`)"
        assert expected["doc_owner"] in owner_gate_cell
        assert expected["decision_gate"] in owner_gate_cell
        assert fail_closed_cell


def test_unsupported_ios_unmanaged_and_platform_matrix_not_safe_by_default() -> None:
    """Exercise uad_platform, apple_mdm_policy, and platform-matrix.yaml offline."""
    ios_identity = platform_mod.detect_platform(system="iOS", machine="arm64", injected=True)
    assert ios_identity.platform is platform_mod.Platform.MOBILE
    assert ios_identity.available is False

    ipados_identity = platform_mod.detect_platform(
        system="iPadOS", machine="arm64", injected=True
    )
    assert ipados_identity.platform is platform_mod.Platform.MOBILE
    assert ipados_identity.available is False

    unknown_identity = platform_mod.detect_platform(
        system="unknown", machine="unknown", injected=True
    )
    assert unknown_identity.platform is platform_mod.Platform.UNAVAILABLE
    assert unknown_identity.available is False

    mobile_adapter = platform_mod.SyntheticServiceAdapter(platform=platform_mod.Platform.MOBILE)
    query_res = mobile_adapter.query_service("com.apple.mdm")
    assert query_res.query_ok is False
    assert query_res.exists is False
    assert query_res.running is False
    assert query_res.error_code is platform_mod.PlatformErrorCode.UNSUPPORTED
    assert query_res.elevated_attempted is False

    # Apple MDM policy preserves not-yet-verified matrix state and user_data isolation
    assert apple_policy_mod.PLATFORM_MATRIX_STATUS == "not-yet-verified"
    assert {"macos", "ios", "ipados"} == set(apple_policy_mod.PROJECT_PLATFORMS)
    assert apple_policy_mod.UNKNOWN_ENROLLMENT not in apple_policy_mod.ENROLLMENT_MODES
    assert apple_policy_mod.classify_command("EraseDevice") == "refused"
    assert apple_policy_mod.classify_command("DeviceInformation") == "inventory"
    assert apple_policy_mod.catalog_admission("SerialNumber") == "user_data_only"
    assert apple_policy_mod.catalog_admission("UDID") == "user_data_only"
    assert apple_policy_mod.catalog_admission("device_id") == "user_data_only"

    # platform-matrix.yaml keeps iPhone/iPad and all targets not-yet-verified (evidence: null)
    statuses = set(PLATFORM_MATRIX["statuses"])
    assert {"unsupported", "os-permission-limited", "requires-mdm", "not-yet-verified"} <= statuses
    by_platform = {entry["platform"]: entry for entry in PLATFORM_MATRIX["platforms"]}
    assert by_platform["iPhone"]["status"] == "not-yet-verified"
    assert by_platform["iPad"]["status"] == "not-yet-verified"
    assert all(entry["status"] == "not-yet-verified" for entry in PLATFORM_MATRIX["platforms"])
    assert all(entry["evidence"] is None for entry in PLATFORM_MATRIX["platforms"])


def test_unavailable_permission_smbios_denied_distinct_and_non_escalating() -> None:
    """Exercise permission_denied path across uad_platform, capability_registration, android."""
    distinction = ARCH_MODEL["defensive_defaults"]["capability_status_distinction"]
    evaluate_capability_status_distinction(distinction)

    # Desktop non-privileged SMBIOS permission denial: never escalates, never empty/safe
    denied_adapter = platform_mod.SyntheticServiceAdapter(
        platform=platform_mod.Platform.LINUX,
        query_error=PermissionError(13, "SMBIOS read permission denied"),
    )
    denied_res = denied_adapter.query_service("smbios")
    assert denied_res.query_ok is False
    assert denied_res.exists is False
    assert denied_res.error_code is platform_mod.PlatformErrorCode.PERMISSION_DENIED
    assert denied_res.elevated_attempted is False

    # Distinct from missing/unavailable and observed_empty
    not_found_res = platform_mod.SyntheticServiceAdapter(
        platform=platform_mod.Platform.LINUX, known_services={}
    ).query_service("smbios")
    assert not_found_res.error_code is platform_mod.PlatformErrorCode.NOT_FOUND
    assert denied_res.error_code is not not_found_res.error_code

    priv_resp = platform_mod.apply(
        {
            "operation": "verify_no_privilege_change",
            "platform": "linux",
            "effective_uid": 1000,
            "elevated": False,
        }
    )
    assert priv_resp["disposition"] == "accepted"
    assert priv_resp["record"]["privilege_check"]["changed"] is False
    assert priv_resp["record"]["privilege_check"]["violations"] == []

    # CapabilityRegistry: missing read:passive permission and unknown state fail closed
    registry = cap_reg_mod.CapabilityRegistry(consent_states={"consent-1": "active"})
    assert registry.capability_states("bastet-collector") == {
        "passive.cpu": cap_reg_mod.UNKNOWN,
        "passive.gpu": cap_reg_mod.UNKNOWN,
        "passive.health": cap_reg_mod.UNKNOWN,
    }
    denied_reg = registry.register(
        {
            "collector_name": "bastet-collector",
            "collector_version": "1.2.0",
            "platform": "linux",
            "capabilities": ("passive.cpu",),
            "consent_event_id": "consent-1",
            "source_contract_version": "1.0.0",
            "permissions": (),
            "signed": True,
        }
    )
    assert denied_reg.registered is False
    assert denied_reg.reason == "permission_denied:read:passive"
    assert denied_reg.granted == ()

    # Android capability registry: restricted hardware serial without privilege stays restricted
    android_serial = android_cap_mod.resolve_capability(
        "build_serial", api_level=35, target_sdk=35, permissions=(), enrollment="none"
    )
    assert android_serial["status"] == "restricted"
    assert android_serial["inferred"] is False
    android_ctrl = android_cap_mod.resolve_capability(
        "workload_start", api_level=35, target_sdk=35
    )
    assert android_ctrl["status"] == "unsupported"
    assert android_ctrl["inferred"] is False


# --- 4. Negative controls: fail-closed governance & runtime refusals ------


@pytest.mark.parametrize(
    ("case_id", "mutator", "expected_code"),
    [
        (
            "nc_high_severity_missing_owner",
            lambda m: m["flows"][1].update({"owner": ""}),
            "missing_flow_owner",
        ),
        (
            "nc_high_severity_missing_decision_gate",
            lambda m: m["flows"][2].update({"decision_gate": None}),
            "missing_high_severity_decision_gate",
        ),
        (
            "nc_high_severity_unmitigated_risk_accepted",
            lambda m: m["flows"][3].update({"residual_risk_decision": "accept_without_gate"}),
            "unmitigated_high_severity_risk",
        ),
        (
            "nc_unknown_platform_marked_safe_by_default",
            lambda m: m["unknown_capability_reviews"][0].update({"marked_safe_by_default": True}),
            "unknown_capability_marked_safe_by_default",
        ),
        (
            "nc_unavailable_permission_not_fail_closed",
            lambda m: m["unknown_capability_reviews"][1].update({"fail_closed": False}),
            "unknown_capability_not_fail_closed",
        ),
        (
            "nc_unknown_capability_missing_owner",
            lambda m: m["unknown_capability_reviews"][0].update({"owner": ""}),
            "missing_unknown_capability_owner",
        ),
        (
            "nc_unknown_capability_missing_decision_gate",
            lambda m: m["unknown_capability_reviews"][1].update({"decision_gate": None}),
            "missing_unknown_capability_gate",
        ),
        (
            "nc_unknown_capability_missing_permission_review",
            lambda m: m["unknown_capability_reviews"].pop(1),
            "incomplete_unknown_capability_coverage",
        ),
    ],
)
def test_negative_controls_residual_risk_governance_fails_closed(
    case_id: str, mutator: Any, expected_code: str
) -> None:
    """Mutating in-memory clones proves governance rejects unsafe defaults."""
    candidate = copy.deepcopy(THREAT_MODEL)
    mutator(candidate)
    with pytest.raises(GovernanceValidationError) as exc_info:
        evaluate_residual_risk_governance(candidate)
    assert exc_info.value.code == expected_code, case_id


def test_negative_controls_conflated_capability_status_and_escalation_refused() -> None:
    """Conflating permission_denied with observed_empty or attempting escalation fails closed."""
    conflated = copy.deepcopy(
        ARCH_MODEL["defensive_defaults"]["capability_status_distinction"]
    )
    conflated["denied"] = conflated["empty"]
    with pytest.raises(GovernanceValidationError) as exc_info:
        evaluate_capability_status_distinction(conflated)
    assert exc_info.value.code == "conflated_capability_statuses"

    read_only = platform_mod.apply({"operation": "assert_read_only", "platform": "linux"})
    refusals = read_only["record"]["read_only_invariant"]["refusals"]
    assert refusals == {
        "start_service": "SERVICE_START_FORBIDDEN",
        "stop_service": "SERVICE_STOP_FORBIDDEN",
        "restart_service": "SERVICE_RESTART_FORBIDDEN",
        "request_elevation": "ELEVATION_FORBIDDEN",
        "execute_shell": "SHELL_FALLBACK_FORBIDDEN",
    }

    for catalog_schema in ("hardware_catalog", "software_catalog"):
        denied = platform_mod.apply(
            {"operation": "detect_platform", "target_collection": catalog_schema}
        )
        assert denied == {
            "disposition": "refused",
            "reason": "forbidden_target_collection",
        }

    # Passive capability registration refuses workload capabilities outright.
    registry = cap_reg_mod.CapabilityRegistry(consent_states={"consent-1": "active"})
    workload_attempt = registry.register(
        {
            "collector_name": "bastet-collector",
            "collector_version": "1.2.0",
            "platform": "linux",
            "capabilities": ("workload.execute",),
            "consent_event_id": "consent-1",
            "source_contract_version": "1.0.0",
            "permissions": ("read:passive",),
            "signed": True,
        }
    )
    assert workload_attempt.registered is False
    assert workload_attempt.reason == "capability_not_approved:workload.execute"


# --- 5. Package-specific invariants & unexercised capability report -------


def test_scoped_verification_report_and_explicit_unexercised_capabilities() -> None:
    """Explicitly report unknown, not_run, and not_supported without mutating repo files."""
    report = build_contract_verification_report()
    assert report["work_item"] == WORK_ITEM_ID
    assert report["issue"] == ISSUE_NUMBER
    assert report["parent_work_item"] == PARENT_WORK_ITEM_ID
    assert report["parent_issue"] == PARENT_ISSUE_NUMBER
    assert report["sibling_work_item"] == SIBLING_WORK_ITEM_ID
    assert report["sibling_issue"] == SIBLING_ISSUE_NUMBER
    assert report["invariant"] == PACKAGE_INVARIANT
    assert report["offline_only"] is True
    assert report["live_network_used"] is False
    assert report["live_database_used"] is False
    assert report["passive_discovery_only"] is True
    assert report["operational_approval_granted"] is False
    assert report["explicit_unknowns_preserved"] is True
    assert report["all_passed"] is True
    assert report["expected_exit_code"] == 0

    assert report["exercised"] == {
        "total_flows": 6,
        "high_severity_flows_with_owner_and_gate": 5,
        "unknown_capability_reviews": 2,
        "unexercised_capabilities_recorded": 8,
    }

    unexercised = report["unexercised_capabilities"]
    assert len(unexercised) == 8
    assert {item["status"] for item in unexercised} == {
        "unknown",
        "not_run",
        "not_supported",
    }

    seen_ids: set[str] = set()
    for item in unexercised:
        cid = item["capability_id"]
        assert cid.startswith("UNEXERCISED-")
        assert cid not in seen_ids
        seen_ids.add(cid)
        assert item["marked_safe_by_default"] is False
        assert item["owner"]
        assert item["decision_gate"]
        assert item["detail"]
        evidence_path = ROOT / item["evidence_ref"]
        assert evidence_path.is_file(), item["evidence_ref"]
        assert item["contract_keyword"] in evidence_path.read_text(encoding="utf-8"), cid
