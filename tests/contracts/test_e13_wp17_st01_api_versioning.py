"""Offline contract tests for UAD-E13-WP17-T01-ST01 (#1031).

Exercises every synthetic case and negative control at
``tests/fixtures/uad/e13/versions/compat/`` against the parent T01 module
(``services/api/versions/compat/versions_compat.py``), covering golden prior
and current payloads, version negotiation, additive fields, enum extension,
sunset migration, unknown version negotiation, and module-mutation controls.

Python 3.12+ stdlib only, 100% offline, synthetic data only.
"""

from __future__ import annotations

import copy
import importlib.util
import json
from pathlib import Path
import socket
import sys
from typing import Any
import unittest.mock

import pytest

ROOT = Path(__file__).resolve().parents[2]
MODULE_PATH = ROOT / "services" / "api" / "versions" / "compat" / "versions_compat.py"
PARENT_FIXTURE_PATH = (
    ROOT / "services" / "api" / "versions" / "compat" / "versions-compat-fixtures.json"
)
CONTRACT_DOC_PATH = (
    ROOT / "docs" / "architecture" / "contracts" / "e13-17-versions-compat.md"
)
FIXTURE_DIR = ROOT / "tests" / "fixtures" / "uad" / "e13" / "versions" / "compat"
CASES_PATH = FIXTURE_DIR / "cases.json"
CONTROLS_PATH = FIXTURE_DIR / "negative-controls.json"
README_PATH = FIXTURE_DIR / "README.md"


def _load_versions_compat(
    source: str | None = None,
    name: str = "versions_compat_st01_1031",
):
    """Load flat versions_compat.py with sys.modules registered before exec_module."""
    if source is None and name in sys.modules:
        return sys.modules[name]
    spec = importlib.util.spec_from_file_location(name, MODULE_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    if source is None:
        spec.loader.exec_module(mod)
    else:
        mod.__file__ = str(MODULE_PATH)
        exec(compile(source, str(MODULE_PATH), "exec"), mod.__dict__)
    return mod


vc = _load_versions_compat()
CASES_DATA: dict[str, Any] = json.loads(CASES_PATH.read_text(encoding="utf-8"))
CONTROLS_DATA: dict[str, Any] = json.loads(CONTROLS_PATH.read_text(encoding="utf-8"))
CASES: list[dict[str, Any]] = CASES_DATA["cases"]
CASES_BY_ID: dict[str, dict[str, Any]] = {case["case_id"]: case for case in CASES}
CONTROLS: list[dict[str, Any]] = CONTROLS_DATA["controls"]
CONTROLS_BY_ID: dict[str, dict[str, Any]] = {
    ctrl["control_id"]: ctrl for ctrl in CONTROLS
}


def _payload(name: str) -> dict[str, Any]:
    return copy.deepcopy(CASES_DATA["payloads"][name])


def _run_case(case: dict[str, Any], module=vc) -> dict[str, Any]:
    op = case["operation"]
    if op == "negotiate":
        return module.negotiate(case["client_version"])
    if op == "validate":
        return module.validate_payload(
            _payload(case["payload"]), case["client_version"]
        )
    if op == "migrate":
        return module.migrate_payload(
            _payload(case["payload"]), case["from_version"]
        )
    if op == "migrate_then_validate":
        migrated = module.migrate_payload(
            _payload(case["payload"]), case["from_version"]
        )
        validated = module.validate_payload(
            migrated["payload"], migrated["migrated_to"]
        )
        return {"migrate": migrated, "validate": validated}
    raise AssertionError(f"Unsupported fixture operation: {op!r}")


def _run_control_request(ctrl: dict[str, Any], module=vc) -> dict[str, Any]:
    kind = ctrl["kind"]
    if kind == "negotiate_refusal":
        return module.negotiate(ctrl["client_version"])
    if kind == "validate_refusal":
        return module.validate_payload(
            copy.deepcopy(ctrl["payload"]), ctrl["client_version"]
        )
    if kind == "migrate_refusal":
        return module.migrate_payload(
            copy.deepcopy(ctrl["payload"]), ctrl["from_version"]
        )
    raise AssertionError(f"Unsupported control request kind: {kind!r}")


def test_fixture_layout_synthetic_markers_and_contract_alignment() -> None:
    assert FIXTURE_DIR.is_dir()
    assert CASES_PATH.is_file()
    assert CONTROLS_PATH.is_file()
    assert README_PATH.is_file()
    assert MODULE_PATH.is_file()
    assert PARENT_FIXTURE_PATH.is_file()
    assert CONTRACT_DOC_PATH.is_file()
    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()
    assert not (FIXTURE_DIR / "__init__.py").exists()

    for doc in (CASES_DATA, CONTROLS_DATA):
        assert doc["issue"] == 1031
        assert doc["work_item"] == "UAD-E13-WP17-T01-ST01"
        assert doc["parent_work_item"] == "UAD-E13-WP17-T01"
        assert doc["contract"] == "uad.e13.versions.compat"
        assert doc["contract_version"] == vc.CONTRACT_VERSION
        assert doc["synthetic"] is True
        assert doc["synthetic_only"] is True
        assert doc["contains_real_pii_or_serials"] is False
        assert "synthetic" in doc["description"].lower()

    spec = CASES_DATA["contract_spec"]
    assert spec["contract_version"] == vc.CONTRACT_VERSION
    assert spec["latest_version"] == vc.LATEST_VERSION
    assert spec["known_versions"] == sorted(vc.CONTRACT_VERSIONS)
    assert spec["sunset_versions"] == sorted(vc.SUNSET_VERSIONS)
    assert spec["migrations"] == vc.MIGRATIONS
    for version, rules in spec["versions"].items():
        actual = vc.CONTRACT_VERSIONS[version]
        assert sorted(actual["fields"]) == rules["fields"]
        assert {
            enum_name: sorted(values)
            for enum_name, values in actual["enums"].items()
        } == rules["enums"]

    assert len(CASES_BY_ID) == len(CASES)
    assert len(CONTROLS_BY_ID) == len(CONTROLS)
    assert all(case.get("synthetic") is True for case in CASES)
    assert all(ctrl.get("synthetic") is True for ctrl in CONTROLS)

    assert {
        "negotiation",
        "golden_prior_payload",
        "golden_current_payload",
        "enum_extension",
        "sunset_migration",
    } <= {case["category"] for case in CASES}
    assert {
        "unknown_negotiation",
        "enum_extension",
        "payload_validation",
        "sunset_migration",
    } <= {ctrl["category"] for ctrl in CONTROLS}


@pytest.mark.parametrize("case", CASES, ids=[case["case_id"] for case in CASES])
def test_api_versioning_fixture_cases(case: dict[str, Any]) -> None:
    with unittest.mock.patch.object(
        socket, "create_connection", side_effect=AssertionError("no live network allowed")
    ):
        result = _run_case(case)
    assert result == case["expected"], case["case_id"]


@pytest.mark.parametrize(
    "ctrl", CONTROLS, ids=[ctrl["control_id"] for ctrl in CONTROLS]
)
def test_api_versioning_negative_controls(ctrl: dict[str, Any]) -> None:
    kind = ctrl["kind"]
    cid = ctrl["control_id"]

    with unittest.mock.patch.object(
        socket, "create_connection", side_effect=AssertionError("no live network allowed")
    ):
        if kind in ("negotiate_refusal", "validate_refusal", "migrate_refusal"):
            assert _run_control_request(ctrl) == ctrl["expected"], cid
        elif kind == "module_mutation":
            source = MODULE_PATH.read_text(encoding="utf-8")
            old_snippet = ctrl["old_snippet"]
            new_snippet = ctrl["new_snippet"]
            assert source.count(old_snippet) == 1, cid
            mutant = _load_versions_compat(
                source.replace(old_snippet, new_snippet),
                name=f"versions_compat_mutant_{cid.lower().replace('-', '_')}",
            )
            if "target_case" in ctrl:
                target = CASES_BY_ID[ctrl["target_case"]]
                assert _run_case(target, module=mutant) != target["expected"], cid
            else:
                target = CONTROLS_BY_ID[ctrl["target_control"]]
                assert (
                    _run_control_request(target, module=mutant) != target["expected"]
                ), cid
        else:
            pytest.fail(f"Unsupported negative control kind: {kind!r}")


def test_inputs_and_contract_tables_remain_immutable() -> None:
    before_payloads = json.dumps(CASES_DATA["payloads"], sort_keys=True)
    for case in CASES:
        _run_case(case)
    assert json.dumps(CASES_DATA["payloads"], sort_keys=True) == before_payloads

    negotiated = vc.negotiate("0.9.0")
    assert negotiated["migration"]["field_map"] == {"name": "device_name"}
    negotiated["migration"]["field_map"]["mutated"] = "should_not_persist"
    assert vc.MIGRATIONS["0.9.0"]["field_map"] == {"name": "device_name"}


def test_parent_fixture_cases_remain_consistent() -> None:
    parent = json.loads(PARENT_FIXTURE_PATH.read_text(encoding="utf-8"))
    assert parent["contract_version"] == vc.CONTRACT_VERSION
    for case in parent["cases"]:
        if case["operation"] == "negotiate":
            result = vc.negotiate(case["client_version"])
        elif case["operation"] == "validate":
            result = vc.validate_payload(
                copy.deepcopy(parent[case["payload"]]), case["client_version"]
            )
        elif case["operation"] == "migrate":
            result = vc.migrate_payload(
                copy.deepcopy(parent[case["payload"]]), case["from_version"]
            )
        else:
            raise AssertionError(f"Unsupported parent op: {case['operation']!r}")
        for key, value in case["expected"].items():
            assert result[key] == value, f"{case['case_id']}:{key}"
