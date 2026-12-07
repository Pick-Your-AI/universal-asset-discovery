"""Offline stdlib-only contract tests for UAD-E13-WP13-T01-ST01 (#997).

Exercises every synthetic case and negative control at
``tests/fixtures/uad/e13/query/filters/`` against the parent T01 module
(``services/api/query/filters/query_filters.py``, #972).
Python 3.12+ stdlib only, 100% offline, synthetic data only.
"""

from __future__ import annotations

from dataclasses import FrozenInstanceError
import importlib.util
import json
from pathlib import Path
import re
import sys
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
QUERY_FILTERS_PATH = ROOT / "services" / "api" / "query" / "filters" / "query_filters.py"
CONTRACT_DOC_PATH = ROOT / "docs" / "architecture" / "contracts" / "e13-13-query-filters.md"
FIXTURE_DIR = ROOT / "tests" / "fixtures" / "uad" / "e13" / "query" / "filters"
CASES_PATH = FIXTURE_DIR / "cases.json"
CONTROLS_PATH = FIXTURE_DIR / "negative-controls.json"
README_PATH = FIXTURE_DIR / "README.md"


def _load_query_filters_module():
    """Load flat query_filters module with sys.modules registration before exec."""
    spec = importlib.util.spec_from_file_location("e13_13_query_filters", QUERY_FILTERS_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


query_filters = _load_query_filters_module()
FilterError = query_filters.FilterError
ParsedFilter = query_filters.ParsedFilter
ParsedFilters = query_filters.ParsedFilters
parse_filters = query_filters.parse_filters

CASES_DATA = json.loads(CASES_PATH.read_text(encoding="utf-8"))
CONTROLS_DATA = json.loads(CONTROLS_PATH.read_text(encoding="utf-8"))
CASES = CASES_DATA["cases"]
CONTROLS = CONTROLS_DATA["controls"]

SECRET_PATTERNS = (
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"),
    re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}"),
    re.compile(r"sk[-_]live_[A-Za-z0-9]{10,}"),
    re.compile(r"AIza[0-9A-Za-z_-]{20,}"),
    re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),
)


def _norm_grammar(grammar: dict[str, Any]) -> dict[str, Any]:
    return {
        name: {
            key: (list(value) if isinstance(value, tuple) else value)
            for key, value in spec.items()
        }
        for name, spec in grammar.items()
    }


def _assert_filter_error(params: dict[Any, Any], expected_code: str, label: str) -> None:
    with pytest.raises(FilterError) as exc_info:
        parse_filters(params)
    err = exc_info.value
    assert err.code == expected_code, f"{label}: expected {expected_code}, got {err.code}"
    assert isinstance(err.message, str) and err.message.strip(), label
    assert str(err) == f"{err.code}: {err.message}", label


def test_fixture_layout_and_synthetic_labeling() -> None:
    assert FIXTURE_DIR.is_dir()
    assert README_PATH.is_file()
    assert CASES_PATH.is_file()
    assert CONTROLS_PATH.is_file()
    assert CONTRACT_DOC_PATH.is_file()
    assert QUERY_FILTERS_PATH.is_file()

    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()
    assert not (FIXTURE_DIR / "__init__.py").exists()
    assert not (QUERY_FILTERS_PATH.parent / "__init__.py").exists()

    for doc in (CASES_DATA, CONTROLS_DATA):
        assert doc["schema_version"] == "1.0.0"
        assert doc["contract_version"] == query_filters.CONTRACT_VERSION
        assert doc["issue"] == 997
        assert doc["work_item"] == "UAD-E13-WP13-T01-ST01"
        assert doc["parent_work_item"] == "UAD-E13-WP13-T01"
        assert doc["synthetic"] is True
        assert doc["synthetic_only"] is True
        assert doc["contains_real_pii_or_serials"] is False

    readme_text = README_PATH.read_text(encoding="utf-8")
    assert "Synthetic" in readme_text
    assert "UAD-E13-WP13-T01-ST01" in readme_text
    assert "#997" in readme_text

    for path in (README_PATH, CASES_PATH, CONTROLS_PATH):
        text = path.read_text(encoding="utf-8")
        for rx in SECRET_PATTERNS:
            assert rx.search(text) is None, f"secret-like pattern in {path}"


def test_grammar_and_contract_doc_alignment() -> None:
    assert _norm_grammar(query_filters.GRAMMAR) == CASES_DATA["grammar"]

    contract_text = CONTRACT_DOC_PATH.read_text(encoding="utf-8")
    for filter_name in query_filters.GRAMMAR:
        assert f"`{filter_name}`" in contract_text
    for code in (
        "unknown_filter",
        "unsupported_operator",
        "malformed_range",
        "invalid_value",
        "invalid_filter",
    ):
        assert f"`{code}`" in contract_text

    categories = {case["category"] for case in CASES}
    assert {
        "combined_filters",
        "malformed_ranges",
        "unsupported_operators",
        "unknown_filters",
        "invalid_values",
        "invalid_filters",
    } <= categories


@pytest.mark.parametrize("case", CASES, ids=lambda case: case["id"])
def test_synthetic_filter_case(case: dict[str, Any]) -> None:
    assert case["synthetic"] is True
    params = case["params"]

    if "expect_error" in case:
        _assert_filter_error(params, case["expect_error"], case["id"])
        return

    parsed = parse_filters(params)
    assert isinstance(parsed, ParsedFilters)
    assert isinstance(parsed.filters, tuple)
    assert all(isinstance(item, ParsedFilter) for item in parsed.filters)
    assert parsed.to_dict() == case["expected"], case["id"]


@pytest.mark.parametrize("control", CONTROLS, ids=lambda control: control["control_id"])
def test_synthetic_negative_control(control: dict[str, Any]) -> None:
    assert control["synthetic"] is True
    operation = control["operation"]

    if operation == "reject_matrix":
        for probe in control["probes"]:
            label = f"{control['control_id']}:{probe['probe_id']}"
            _assert_filter_error(probe["params"], probe["expect_error"], label)
        return

    if operation == "canonical_immutability":
        parsed_a = parse_filters(control["params_a"])
        parsed_b = parse_filters(control["params_b"])
        assert parsed_a == parsed_b
        assert json.dumps(parsed_a.to_dict(), sort_keys=True) == json.dumps(
            parsed_b.to_dict(), sort_keys=True
        )
        expected = control["expected"]
        assert len(parsed_a.filters) == expected["filter_count"]
        assert [[item.name, item.operator] for item in parsed_a.filters] == expected[
            "ordered_pairs"
        ]

        with pytest.raises(FrozenInstanceError):
            parsed_a.filters = ()  # type: ignore[misc]
        with pytest.raises(FrozenInstanceError):
            parsed_a.filters[0].value = "mutated"  # type: ignore[misc]
        return

    raise AssertionError(f"Unhandled negative control operation: {operation!r}")


@pytest.mark.parametrize("bad_key", [123, None, True])
def test_non_string_filter_keys_fail_closed(bad_key: Any) -> None:
    _assert_filter_error({bad_key: "hardware"}, "invalid_filter", repr(bad_key))
