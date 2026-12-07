"""Offline stdlib-only contract tests for UAD-E13-WP16-T01-ST01 (#1029).

Exercises every synthetic case and negative control at
``tests/fixtures/uad/e13/evidence/attribution/`` against the parent T01 module
(``services/api/evidence/attribution/evidence_attribution.py``, #975).
Python 3.12+ stdlib only, 100% offline, synthetic data only.
"""

from __future__ import annotations

import copy
import importlib.util
import json
from pathlib import Path
import re
import socket
import sys
from typing import Any
import unittest.mock

import pytest

ROOT = Path(__file__).resolve().parents[2]
MODULE_PATH = (
    ROOT / "services" / "api" / "evidence" / "attribution" / "evidence_attribution.py"
)
PARENT_FIXTURE_PATH = (
    ROOT
    / "services"
    / "api"
    / "evidence"
    / "attribution"
    / "evidence-attribution-fixtures.json"
)
CONTRACT_DOC_PATH = (
    ROOT / "docs" / "architecture" / "contracts" / "e13-16-evidence-attribution.md"
)
FIXTURE_DIR = ROOT / "tests" / "fixtures" / "uad" / "e13" / "evidence" / "attribution"
CASES_PATH = FIXTURE_DIR / "cases.json"
CONTROLS_PATH = FIXTURE_DIR / "negative-controls.json"
README_PATH = FIXTURE_DIR / "README.md"

SECRET_PATTERNS = (
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"),
    re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}"),
    re.compile(r"sk[-_]live_[A-Za-z0-9]{10,}"),
    re.compile(r"rk[-_]live_[A-Za-z0-9]{10,}"),
    re.compile(r"AIza[0-9A-Za-z_-]{20,}"),
    re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),
)


def _load_attribution_module(
    source: str | None = None, name: str = "e13_16_evidence_attribution_1029"
):
    """Load flat evidence_attribution.py with sys.modules registered before exec."""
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


ea = _load_attribution_module()

CASES_DATA: dict[str, Any] = json.loads(CASES_PATH.read_text(encoding="utf-8"))
CONTROLS_DATA: dict[str, Any] = json.loads(CONTROLS_PATH.read_text(encoding="utf-8"))
CASES: list[dict[str, Any]] = CASES_DATA["cases"]
CASES_BY_ID: dict[str, dict[str, Any]] = {case["case_id"]: case for case in CASES}
CONTROLS: list[dict[str, Any]] = CONTROLS_DATA["controls"]


def _extract_outcome(summary: dict[str, Any]) -> dict[str, Any]:
    return {
        "field": summary["field"],
        "value": summary["value"],
        "confidence": summary["confidence"],
        "timestamps": summary["timestamps"],
        "policy_decision": summary["policy_decision"],
        "source_count": len(summary["sources"]),
        "source_ids": [src["source_id"] for src in summary["sources"]],
        "raw_ref_status": summary["raw_ref_status"],
        "withheld_fields": summary["withheld_fields"],
    }


def _block_network():
    return unittest.mock.patch.object(
        socket,
        "create_connection",
        side_effect=AssertionError("no live network allowed"),
    )


def test_fixture_layout_synthetic_markers_and_contract_alignment() -> None:
    assert FIXTURE_DIR.is_dir()
    assert README_PATH.is_file()
    assert CASES_PATH.is_file()
    assert CONTROLS_PATH.is_file()
    assert MODULE_PATH.is_file()
    assert CONTRACT_DOC_PATH.is_file()

    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()
    assert not (FIXTURE_DIR / "__init__.py").exists()
    assert not (MODULE_PATH.parent / "__init__.py").exists()

    for payload in (CASES_DATA, CONTROLS_DATA):
        assert payload["schema_version"] == "1.0.0"
        assert payload["contract"] == "uad.e13.evidence.attribution"
        assert payload["contract_version"] == ea.CONTRACT_VERSION
        assert payload["issue"] == 1029
        assert payload["work_item"] == "UAD-E13-WP16-T01-ST01"
        assert payload["parent_work_item"] == "UAD-E13-WP16-T01"
        assert payload["synthetic"] is True
        assert payload["synthetic_only"] is True
        assert payload["contains_real_pii_or_serials"] is False
        assert "synthetic" in payload["description"].lower()

    readme_text = README_PATH.read_text(encoding="utf-8")
    assert "Synthetic" in readme_text
    assert "UAD-E13-WP16-T01-ST01" in readme_text
    assert "#1029" in readme_text

    for path in (README_PATH, CASES_PATH, CONTROLS_PATH):
        text = path.read_text(encoding="utf-8")
        for rx in SECRET_PATTERNS:
            assert rx.search(text) is None, f"secret-like pattern in {path}"

    required_categories = {
        "multi_source_disagreement",
        "expired_raw_reference",
        "catalog_visibility",
    }
    assert required_categories <= {case["category"] for case in CASES}
    assert required_categories <= {ctrl["category"] for ctrl in CONTROLS}
    assert len(CASES_BY_ID) == len(CASES)
    assert len({ctrl["control_id"] for ctrl in CONTROLS}) == len(CONTROLS)
    assert all(case.get("synthetic") is True for case in CASES)
    assert all(ctrl.get("synthetic") is True for ctrl in CONTROLS)

    contract_text = CONTRACT_DOC_PATH.read_text(encoding="utf-8")
    for token in (
        "confidence",
        "timestamps",
        "policy_decision",
        "sources",
        "raw_ref_status",
        "withheld_fields",
        "FORBIDDEN_FIELDS",
    ):
        assert f"`{token}`" in contract_text


@pytest.mark.parametrize("case", CASES, ids=[c["case_id"] for c in CASES])
def test_attribution_fixture_cases(case: dict[str, Any]) -> None:
    now = case.get("now", CASES_DATA["now"])
    with _block_network():
        summary = ea.build_attribution(
            case["field"], copy.deepcopy(case["claims"]), now=now
        )

    expected = case["expected"]
    outcome = _extract_outcome(summary)
    for key, val in expected.items():
        if key == "source_types":
            assert [src["source_type"] for src in summary["sources"]] == val, case[
                "case_id"
            ]
        else:
            assert outcome[key] == val, case["case_id"]

    assert set(summary) == {
        "field",
        "value",
        "confidence",
        "timestamps",
        "policy_decision",
        "sources",
        "raw_ref_status",
        "withheld_fields",
    }
    for src in summary["sources"]:
        assert set(src) == {"source_id", "source_type", "recorded_at"}

    serialized_sources = json.dumps(summary["sources"])
    for claim in case["claims"]:
        for key, value in claim.items():
            if key.lower() in ea.FORBIDDEN_FIELDS:
                assert str(value) not in serialized_sources
        raw_ref = claim.get("raw_ref")
        if isinstance(raw_ref, dict) and "raw_ref_id" in raw_ref:
            assert str(raw_ref["raw_ref_id"]) not in json.dumps(summary)


def test_parent_t01_fixture_remains_compatible() -> None:
    parent = json.loads(PARENT_FIXTURE_PATH.read_text(encoding="utf-8"))
    with _block_network():
        for case in parent["cases"]:
            summary = ea.build_attribution(
                case["field"], copy.deepcopy(case["claims"]), now=parent["now"]
            )
            expected = case["expected"]
            if "value" in expected:
                assert summary["value"] == expected["value"], case["case_id"]
            if "confidence" in expected:
                assert summary["confidence"] == expected["confidence"], case["case_id"]
            if "preferred_claim_id" in expected:
                assert (
                    summary["policy_decision"]["preferred_claim_id"]
                    == expected["preferred_claim_id"]
                ), case["case_id"]
            if "tie" in expected:
                assert summary["policy_decision"]["tie"] is expected["tie"], case[
                    "case_id"
                ]
            if "source_count" in expected:
                assert len(summary["sources"]) == expected["source_count"], case[
                    "case_id"
                ]
            if "raw_ref_status" in expected:
                assert summary["raw_ref_status"] == expected["raw_ref_status"], case[
                    "case_id"
                ]
            if "withheld_fields" in expected:
                assert summary["withheld_fields"] == expected["withheld_fields"], case[
                    "case_id"
                ]


@pytest.mark.parametrize("ctrl", CONTROLS, ids=[c["control_id"] for c in CONTROLS])
def test_attribution_negative_controls(ctrl: dict[str, Any]) -> None:
    op = ctrl["operation"]
    now = ctrl.get("now", CONTROLS_DATA["now"])

    with _block_network():
        if op == "forbidden_fields_matrix":
            probe_values = ctrl["forbidden_probe_values"]
            assert set(probe_values) == set(ea.FORBIDDEN_FIELDS)
            for forbidden_key, forbidden_val in probe_values.items():
                claim = copy.deepcopy(ctrl["base_claim"])
                claim[forbidden_key] = forbidden_val
                summary = ea.build_attribution(ctrl["field"], [claim], now=now)
                assert summary["withheld_fields"] == [forbidden_key]
                assert summary["value"] == ctrl["expected"]["visible_value"]
                serialized = json.dumps(summary)
                assert forbidden_val not in serialized
                assert forbidden_key not in json.dumps(summary["sources"])

        elif op == "case_insensitive_withhold":
            summary = ea.build_attribution(
                ctrl["field"], [copy.deepcopy(ctrl["claim"])], now=now
            )
            assert summary["withheld_fields"] == ctrl["expected"]["withheld_fields"]
            assert summary["value"] == ctrl["expected"]["visible_value"]
            serialized = json.dumps(summary)
            for token in ctrl["forbidden_tokens"]:
                assert token not in serialized

        elif op == "raw_ref_non_leakage":
            summary = ea.build_attribution(
                ctrl["field"], [copy.deepcopy(ctrl["claim"])], now=now
            )
            assert summary["raw_ref_status"] == ctrl["expected"]["raw_ref_status"]
            serialized = json.dumps(summary)
            for token in ctrl["forbidden_tokens"]:
                assert token not in serialized

        elif op == "no_timestamp_synthesis":
            summary = ea.build_attribution(
                ctrl["field"], [copy.deepcopy(ctrl["claim"])], now=now
            )
            assert summary["timestamps"]["observed_at"] is ctrl["expected"]["observed_at"]
            assert summary["timestamps"]["ingested_at"] == ctrl["expected"]["ingested_at"]

        elif op == "empty_claims_refused":
            assert ctrl["expected"]["exception"] == "ValueError"
            with pytest.raises(ValueError):
                ea.build_attribution(ctrl["field"], copy.deepcopy(ctrl["claims"]), now=now)

        elif op == "immutability_and_permutation":
            case = CASES_BY_ID[ctrl["target_case_id"]]
            original_claims = copy.deepcopy(case["claims"])
            snapshot = json.dumps(original_claims, sort_keys=True)
            forward = ea.build_attribution(case["field"], original_claims, now=now)
            assert json.dumps(original_claims, sort_keys=True) == snapshot

            reversed_claims = list(reversed(copy.deepcopy(case["claims"])))
            backward = ea.build_attribution(case["field"], reversed_claims, now=now)
            for stable_key in (
                "field",
                "value",
                "confidence",
                "timestamps",
                "policy_decision",
                "raw_ref_status",
                "withheld_fields",
            ):
                assert forward[stable_key] == backward[stable_key]

        elif op == "module_mutation":
            source = MODULE_PATH.read_text(encoding="utf-8")
            old_snippet = ctrl["old_snippet"]
            new_snippet = ctrl["new_snippet"]
            assert source.count(old_snippet) == 1, ctrl["control_id"]
            mutant = _load_attribution_module(
                source.replace(old_snippet, new_snippet),
                name=f"evidence_attribution_mutant_{ctrl['control_id'].lower().replace('-', '_')}",
            )
            case = CASES_BY_ID[ctrl["target_case_id"]]
            mutant_summary = mutant.build_attribution(
                case["field"],
                copy.deepcopy(case["claims"]),
                now=case.get("now", CASES_DATA["now"]),
            )
            mutant_outcome = _extract_outcome(mutant_summary)
            expected_subset = {
                key: case["expected"][key]
                for key in case["expected"]
                if key in mutant_outcome
            }
            assert mutant_outcome != expected_subset, ctrl["control_id"]

        else:
            pytest.fail(f"Unsupported negative control operation: {op!r}")
