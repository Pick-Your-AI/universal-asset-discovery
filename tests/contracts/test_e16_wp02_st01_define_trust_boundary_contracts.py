"""Offline stdlib-only contract tests for UAD-E16-WP02-T01-ST01 (#1185).

Exercises trust-boundary interface contracts, service role bindings, data
classifications, doc-to-fixture parity, interface-to-role-matrix alignment,
and fail-closed negative controls in ``tests/fixtures/security/architecture.json``
and ``docs/security/architecture.md`` against the parent T01 test module
(``docs/security/test_security_architecture.py``, #1156).

Python 3.12+ stdlib only (+ pytest), 100% offline, synthetic data only.
"""

from __future__ import annotations

import copy
import importlib.util
import json
from pathlib import Path
import re
import sys
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
DOC_PATH = ROOT / "docs" / "security" / "architecture.md"
FIXTURE_PATH = ROOT / "tests" / "fixtures" / "security" / "architecture.json"
PARENT_T01_PATH = ROOT / "docs" / "security" / "test_security_architecture.py"
PARENT_T01_MODULE_NAME = "uad_e16_wp02_t01_security_architecture"

FORBIDDEN_SECRET_KEY_NAMES = {
    "client_secret",
    "api_key",
    "password",
    "serial_number",
    "private_key",
    "secret",
    "token",
}


def _load_parent_t01() -> Any:
    if PARENT_T01_MODULE_NAME in sys.modules:
        return sys.modules[PARENT_T01_MODULE_NAME]
    spec = importlib.util.spec_from_file_location(PARENT_T01_MODULE_NAME, PARENT_T01_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


t01 = _load_parent_t01()


def _load_model() -> dict[str, Any]:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


def _strip_md_code(cell: str) -> str:
    text = cell.strip()
    if text.startswith("`") and text.endswith("`") and len(text) >= 2:
        return text[1:-1]
    return text


def _parse_action_list(cell: str) -> list[str]:
    cleaned = _strip_md_code(cell)
    if cleaned == "none":
        return []
    return [_strip_md_code(item) for item in cell.split(",") if item.strip()]


def _parse_interface_table(doc_text: str) -> dict[str, dict[str, Any]]:
    section_match = re.search(
        r"## 3\. Trust-boundary interface contracts.*?(?=\n### |\n## |\Z)",
        doc_text,
        flags=re.DOTALL,
    )
    assert section_match is not None, "Missing Section 3 in docs/security/architecture.md"
    section = section_match.group(0)
    rows: dict[str, dict[str, Any]] = {}
    for line in section.splitlines():
        stripped = line.strip()
        if not stripped.startswith("|"):
            continue
        cells = [cell.strip() for cell in stripped.strip("|").split("|")]
        if len(cells) != 7:
            continue
        if cells[0] in {"Interface ID", "---"} or set(cells[0]) <= {"-"}:
            continue
        iface_id = _strip_md_code(cells[0])
        rows[iface_id] = {
            "interface_id": iface_id,
            "service_role": _strip_md_code(cells[1]),
            "target_boundary": cells[2].replace("`", "").strip(),
            "data_classification": _strip_md_code(cells[3]),
            "allowed_read_actions": _parse_action_list(cells[4]),
            "allowed_write_actions": _parse_action_list(cells[5]),
            "fail_closed_behavior": cells[6].strip(),
        }
    return rows


def _collect_json_keys(payload: Any, found: set[str]) -> None:
    if isinstance(payload, dict):
        for key, value in payload.items():
            found.add(str(key).lower())
            _collect_json_keys(value, found)
    elif isinstance(payload, list):
        for item in payload:
            _collect_json_keys(item, found)


def evaluate_trust_boundary_request(
    model: dict[str, Any],
    request: dict[str, Any],
) -> dict[str, Any]:
    """Evaluate a synthetic boundary request fail-closed against the fixture model."""
    interfaces = {
        iface["interface_id"]: iface
        for iface in model.get("declared_interfaces", [])
        if iface.get("interface_id")
    }
    matrix = model.get("schema_role_matrix", {})
    classifications = model.get("data_classifications", {})

    interface_id = request.get("interface_id")
    if not isinstance(interface_id, str) or not interface_id or interface_id not in interfaces:
        return {
            "allowed": False,
            "status": 403,
            "reason": "unclassified_interface_rejected",
        }

    iface = interfaces[interface_id]
    role = request.get("role")
    if not isinstance(role, str) or role not in matrix:
        return {
            "allowed": False,
            "status": 403,
            "reason": "unknown_service_role",
        }

    if role != iface["service_role"]:
        return {
            "allowed": False,
            "status": 403,
            "reason": "role_interface_mismatch",
        }

    data_classification = request.get("data_classification")
    if not isinstance(data_classification, str) or data_classification not in classifications:
        return {
            "allowed": False,
            "status": 403,
            "reason": "unclassified_data_classification_rejected",
        }

    if data_classification != iface["data_classification"]:
        return {
            "allowed": False,
            "status": 403,
            "reason": "data_classification_mismatch",
        }

    if not iface.get("fail_closed_behavior"):
        return {
            "allowed": False,
            "status": 403,
            "reason": "missing_fail_closed_contract",
        }

    action_kind = request.get("action_kind")
    action = request.get("action")
    if action_kind == "read":
        declared_actions = iface.get("allowed_read_actions", [])
    elif action_kind == "write":
        declared_actions = iface.get("allowed_write_actions", [])
    else:
        return {
            "allowed": False,
            "status": 403,
            "reason": "undeclared_interface_action",
        }

    if action not in declared_actions:
        return {
            "allowed": False,
            "status": 403,
            "reason": "undeclared_interface_action",
        }

    role_grants = matrix[role]
    direct_db_access = bool(request.get("direct_db_access", False))
    bindings = iface.get("matrix_bindings", {})
    if direct_db_access and not bindings.get("allow_direct_db_access", False):
        return {
            "allowed": False,
            "status": 403,
            "reason": "direct_collector_db_access_denied",
        }

    target_schema = request.get("target_schema")
    if target_schema is not None:
        if target_schema not in role_grants:
            return {
                "allowed": False,
                "status": 403,
                "reason": "matrix_permission_denied",
            }
        matrix_operation = request.get("matrix_operation", action_kind)
        if matrix_operation not in role_grants[target_schema]:
            return {
                "allowed": False,
                "status": 403,
                "reason": "matrix_permission_denied",
            }
        if target_schema in t01.CATALOG_SCHEMAS:
            forbidden = set(request.get("payload_fields", [])) & t01.FORBIDDEN_CATALOG_FIELDS
            if forbidden:
                return {
                    "allowed": False,
                    "status": 400,
                    "reason": "forbidden_unit_identifier_in_catalog",
                }

    class_meta = classifications[data_classification]
    if class_meta.get("tenant_scoped") and request.get("tenant_match") is False:
        return {
            "allowed": False,
            "status": 403,
            "reason": "cross_tenant_rls_violation",
        }

    if data_classification == "catalog_public_or_curated":
        forbidden = set(request.get("payload_fields", [])) & t01.FORBIDDEN_CATALOG_FIELDS
        if forbidden:
            return {
                "allowed": False,
                "status": 400,
                "reason": "forbidden_unit_identifier_in_catalog",
            }

    if interface_id == "interface_release_gate" and action_kind == "write":
        if request.get("signature_present") is not True:
            return {
                "allowed": False,
                "status": 412,
                "reason": "release_gate_precondition_failed",
            }

    return {
        "allowed": True,
        "status": 200 if action_kind == "read" else (202 if interface_id == "interface_ingest_submit" or action == "request_subject_deletion" else 201),
        "reason": "allowed",
    }


def test_layout_and_synthetic_fixture_invariants() -> None:
    assert FIXTURE_PATH == t01.FIXTURE
    assert DOC_PATH.is_file()
    assert FIXTURE_PATH.is_file()
    assert PARENT_T01_PATH.is_file()
    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()
    assert not (ROOT / "docs" / "__init__.py").exists()

    model = _load_model()
    assert "UAD-E16-WP02-T01-ST01" in model["issue_refs"]
    assert "UAD-E16-WP02-T01" in model["issue_refs"]
    assert model["synthetic_only"] is True
    assert model["contains_real_pii_or_serials"] is False

    raw = FIXTURE_PATH.read_text(encoding="utf-8")
    for pattern, label in t01.SECRET_PATTERNS:
        assert not pattern.search(raw), f"fixture contains {label}"

    json_keys: set[str] = set()
    _collect_json_keys(model, json_keys)
    assert not (FORBIDDEN_SECRET_KEY_NAMES & json_keys)


def test_markdown_doc_and_fixture_trust_boundaries_are_in_sync() -> None:
    doc_text = DOC_PATH.read_text(encoding="utf-8")
    model = _load_model()
    doc_interfaces = _parse_interface_table(doc_text)
    fixture_interfaces = {iface["interface_id"]: iface for iface in model["declared_interfaces"]}

    assert set(doc_interfaces) == set(fixture_interfaces)
    for iface_id, fixture_iface in fixture_interfaces.items():
        doc_iface = doc_interfaces[iface_id]
        assert doc_iface["service_role"] == fixture_iface["service_role"], iface_id
        assert doc_iface["target_boundary"] == fixture_iface["target_boundary"], iface_id
        assert doc_iface["data_classification"] == fixture_iface["data_classification"], iface_id
        assert doc_iface["allowed_read_actions"] == fixture_iface["allowed_read_actions"], iface_id
        assert doc_iface["allowed_write_actions"] == fixture_iface["allowed_write_actions"], iface_id
        assert doc_iface["fail_closed_behavior"], iface_id

    for classification_name in model["data_classifications"]:
        assert f"`{classification_name}`" in doc_text, classification_name
    assert "unclassified_interface_rejected" in doc_text
    assert "UAD-E16-WP02-T01-ST01" in doc_text


def test_every_declared_interface_has_actions_classification_and_role_matrix_alignment() -> None:
    model = _load_model()
    matrix = model["schema_role_matrix"]
    classifications = model["data_classifications"]
    declared = model["declared_interfaces"]

    assert tuple(model["only_allowed_collector_to_tenant_path"]) == t01.EXPECTED_COLLECTOR_PATH
    assert set(matrix) == {iface["service_role"] for iface in declared}

    for iface in declared:
        iface_id = iface["interface_id"]
        role = iface["service_role"]
        classification = iface["data_classification"]

        assert role in matrix, f"{iface_id}: role {role} missing from schema_role_matrix"
        assert classification in classifications, f"{iface_id}: unknown classification {classification}"
        assert isinstance(iface["allowed_read_actions"], list), iface_id
        assert isinstance(iface["allowed_write_actions"], list), iface_id
        assert iface["allowed_read_actions"] or iface["allowed_write_actions"], iface_id
        assert iface["fail_closed_behavior"], iface_id
        assert iface["target_boundary"], iface_id

        bindings = iface["matrix_bindings"]
        role_grants = matrix[role]
        for schema_name, required_actions in bindings["schemas"].items():
            assert schema_name in role_grants, f"{iface_id}: {schema_name} missing in matrix"
            assert set(required_actions) <= set(role_grants[schema_name]), (
                f"{iface_id}: {required_actions} exceeds matrix grants {role_grants[schema_name]}"
            )
        if "catalog_promotion" in bindings:
            assert role_grants["catalog_promotion"] is bindings["catalog_promotion"], iface_id

        if role == "role_collector_client":
            assert bindings["allow_direct_db_access"] is False
            for schema_name in ("user_data", *t01.CATALOG_SCHEMAS):
                assert role_grants[schema_name] == []
        elif role == "role_collector_ingest":
            assert set(bindings["schemas"]) == {"user_data"}
            assert role_grants["hardware_catalog"] == []
            assert role_grants["software_catalog"] == []
        elif role == "role_catalog_maintainer":
            assert role_grants["user_data"] == []
            assert role_grants["catalog_promotion"] is True
        elif role == "role_release_ops":
            assert bindings["allow_direct_db_access"] is False
            assert role_grants["catalog_promotion"] is False
            for schema_name in ("user_data", *t01.CATALOG_SCHEMAS):
                assert role_grants[schema_name] == ["ddl_migration_only"]


def test_trust_boundary_contract_cases_cover_all_declared_interfaces_and_controls() -> None:
    model = _load_model()
    cases = model["trust_boundary_contract_cases"]
    declared_ids = {iface["interface_id"] for iface in model["declared_interfaces"]}

    positive_interfaces = {
        case["interface_id"]
        for case in cases
        if case["expected_allowed"] is True
    }
    assert positive_interfaces == declared_ids

    negative_reasons = {
        case["expected_reason"]
        for case in cases
        if case["expected_allowed"] is False
    }
    assert {
        "unclassified_interface_rejected",
        "unclassified_data_classification_rejected",
        "data_classification_mismatch",
        "unknown_service_role",
        "role_interface_mismatch",
        "undeclared_interface_action",
        "direct_collector_db_access_denied",
        "matrix_permission_denied",
        "cross_tenant_rls_violation",
        "forbidden_unit_identifier_in_catalog",
        "release_gate_precondition_failed",
    } <= negative_reasons


@pytest.mark.parametrize(
    "case",
    _load_model()["trust_boundary_contract_cases"],
    ids=lambda c: c["case_id"],
)
def test_trust_boundary_contract_case_evaluates_as_expected(case: dict[str, Any]) -> None:
    assert case["synthetic"] is True
    model = _load_model()
    outcome = evaluate_trust_boundary_request(model, case)
    assert outcome["allowed"] is case["expected_allowed"], (case["case_id"], outcome)
    assert outcome["reason"] == case["expected_reason"], (case["case_id"], outcome)
    if case["expected_allowed"] is False:
        assert outcome["status"] == case["expected_status"], (case["case_id"], outcome)
    else:
        assert outcome["status"] in {200, 201, 202}, (case["case_id"], outcome)


@pytest.mark.parametrize(
    "op",
    _load_model()["synthetic_operations"],
    ids=lambda o: o["case_id"],
)
def test_parent_synthetic_operations_align_with_trust_boundary_contracts(op: dict[str, Any]) -> None:
    model = _load_model()
    interfaces = {iface["interface_id"]: iface for iface in model["declared_interfaces"]}
    matrix = model["schema_role_matrix"]

    if op["interface_id"] == t01.UNCLASSIFIED_INTERFACE:
        decision = evaluate_trust_boundary_request(
            model,
            {
                "interface_id": op["interface_id"],
                "role": op["role"],
                "data_classification": "tenant_restricted",
                "action_kind": "read",
                "action": "read_tenant_devices",
                "target_schema": op["target_schema"],
                "tenant_match": op["tenant_match"],
                "payload_fields": op["payload_fields"],
            },
        )
        assert decision["allowed"] is False
        assert decision["reason"] == "unclassified_interface_rejected"
        return

    iface = interfaces[op["interface_id"]]
    assert op["role"] == iface["service_role"], op["case_id"]
    if op["operation"] == "catalog_promotion":
        decision = evaluate_trust_boundary_request(
            model,
            {
                "interface_id": op["interface_id"],
                "role": op["role"],
                "data_classification": iface["data_classification"],
                "action_kind": "write",
                "action": "promote_sanitized_catalog_definition",
                "target_schema": op["target_schema"],
                "matrix_operation": "insert",
                "direct_db_access": True,
                "tenant_match": op["tenant_match"],
                "payload_fields": op["payload_fields"],
            },
        )
        assert decision["allowed"] is op["expected_allowed"], (op["case_id"], decision)
        if not op["expected_allowed"]:
            assert decision["reason"] == op["expected_reason"]
    else:
        action_kind = "read" if op["operation"] == "read" else "write"
        declared_actions = (
            iface["allowed_read_actions"]
            if action_kind == "read"
            else iface["allowed_write_actions"]
        )
        decision = evaluate_trust_boundary_request(
            model,
            {
                "interface_id": op["interface_id"],
                "role": op["role"],
                "data_classification": iface["data_classification"],
                "action_kind": action_kind,
                "action": declared_actions[0],
                "target_schema": op["target_schema"],
                "matrix_operation": op["operation"],
                "direct_db_access": True,
                "tenant_match": op["tenant_match"],
                "payload_fields": op["payload_fields"],
            },
        )
        expected_matrix_allowed = op["operation"] in matrix[op["role"]][op["target_schema"]]
        assert decision["allowed"] is expected_matrix_allowed is op["expected_allowed"]


def test_negative_in_memory_mutations_fail_closed() -> None:
    base = _load_model()

    # 1. Removing a declared interface causes requests to that path to fail closed.
    missing_iface_model = copy.deepcopy(base)
    missing_iface_model["declared_interfaces"] = [
        iface
        for iface in missing_iface_model["declared_interfaces"]
        if iface["interface_id"] != "interface_ingest_submit"
    ]
    res_removed = evaluate_trust_boundary_request(
        missing_iface_model,
        {
            "interface_id": "interface_ingest_submit",
            "role": "role_collector_client",
            "data_classification": "tenant_restricted",
            "action_kind": "write",
            "action": "submit_observation_envelope_v1",
        },
    )
    assert res_removed == {
        "allowed": False,
        "status": 403,
        "reason": "unclassified_interface_rejected",
    }

    # 2. Clearing fail_closed_behavior on a declared interface fails closed.
    missing_fc_model = copy.deepcopy(base)
    for iface in missing_fc_model["declared_interfaces"]:
        if iface["interface_id"] == "interface_enroll_device":
            iface["fail_closed_behavior"] = ""
    res_no_fc = evaluate_trust_boundary_request(
        missing_fc_model,
        {
            "interface_id": "interface_enroll_device",
            "role": "role_collector_client",
            "data_classification": "tenant_confidential",
            "action_kind": "write",
            "action": "create_device_enrollment",
        },
    )
    assert res_no_fc == {
        "allowed": False,
        "status": 403,
        "reason": "missing_fail_closed_contract",
    }

    # 3. Unknown action_kind fails closed.
    res_bad_kind = evaluate_trust_boundary_request(
        base,
        {
            "interface_id": "interface_user_lifecycle",
            "role": "role_user_api",
            "data_classification": "tenant_restricted",
            "action_kind": "execute",
            "action": "read_tenant_devices",
        },
    )
    assert res_bad_kind == {
        "allowed": False,
        "status": 403,
        "reason": "undeclared_interface_action",
    }
