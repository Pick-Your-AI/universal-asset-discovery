"""Tests for the allowlisted typed filter grammar (#972)."""

from __future__ import annotations

import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import query_filters  # noqa: E402
from query_filters import FilterError, parse_filters  # noqa: E402

FIXTURE_PATH = HERE / "query-filters-fixtures.json"


def _load_fixture() -> dict:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


def _norm_grammar(grammar: dict) -> dict:
    return {
        name: {key: (list(value) if isinstance(value, tuple) else value) for key, value in spec.items()}
        for name, spec in grammar.items()
    }


def test_fixture_metadata_matches_contract() -> None:
    fixture = _load_fixture()
    assert fixture["contract_version"] == "1.0.0"
    assert _norm_grammar(query_filters.GRAMMAR) == fixture["grammar"]


def test_each_case() -> None:
    fixture = _load_fixture()
    for case in fixture["cases"]:
        if "expect_error" in case:
            try:
                parse_filters(case["params"])
            except FilterError as error:
                assert error.code == case["expect_error"], case["case_id"]
            else:
                raise AssertionError(f"{case['case_id']}: expected FilterError")
        else:
            result = parse_filters(case["params"])
            assert result.to_dict()["filters"] == case["expected"], case["case_id"]


def test_combined_filters_compose_predictably() -> None:
    result = parse_filters({
        "observed_at_after": "2026-01-01T00:00:00Z",
        "observed_at_before": "2026-01-02T00:00:00Z",
        "category": "hardware",
        "status": "active",
        "source": "boinc",
    })
    names = [f"{f.name}:{f.operator}" for f in result.filters]
    assert names == [
        "category:eq",
        "observed_at:after",
        "observed_at:before",
        "source:eq",
        "status:eq",
    ]


def test_parse_is_deterministic() -> None:
    params = {
        "source": "boinc",
        "category": "hardware",
        "observed_at_after": "2026-01-01T00:00:00Z",
    }
    first = parse_filters(params)
    second = parse_filters(dict(reversed(list(params.items()))))
    assert first == second
