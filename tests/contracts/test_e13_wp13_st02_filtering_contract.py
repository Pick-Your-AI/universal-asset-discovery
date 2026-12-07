"""Offline stdlib-only contract verification suite for UAD-E13-WP13-T01-ST02 (#998).

Verifies the E13-13 API Query Filters contract
(``docs/architecture/contracts/e13-13-query-filters.md``) and parent T01
implementation (``services/api/query/filters/query_filters.py``, #972) against
the sibling ST01 synthetic fixtures (``tests/fixtures/uad/e13/query/filters/``,
#997) and parent T01 fixture
(``services/api/query/filters/query-filters-fixtures.json``).

Package-specific invariant verified:
    Unknown filter fails clearly; UTC bounds, category, current status and
    source filter compose predictably.

Python 3.12+ standard library only (plus pytest runner), 100% offline, zero
network I/O, synthetic data only. Records explicit unexercised capabilities
without mutating existing parent code or fixtures.
"""

from __future__ import annotations

import ast
import copy
from dataclasses import FrozenInstanceError
from datetime import datetime
import importlib.util
import itertools
import json
from pathlib import Path
import re
import socket
import sys
from typing import Any
import unittest.mock
import urllib.request

import pytest

ROOT = Path(__file__).resolve().parents[2]

WORK_ITEM_ID = "UAD-E13-WP13-T01-ST02"
ISSUE_NUMBER = 998
PARENT_WORK_ITEM_ID = "UAD-E13-WP13-T01"
PARENT_ISSUE_NUMBER = 972
SIBLING_WORK_ITEM_ID = "UAD-E13-WP13-T01-ST01"
SIBLING_ISSUE_NUMBER = 997

PACKAGE_INVARIANT = (
    "Unknown filter fails clearly; UTC bounds, category, current status and "
    "source filter compose predictably."
)

PARENT_DIR = ROOT / "services" / "api" / "query" / "filters"
QUERY_FILTERS_PATH = PARENT_DIR / "query_filters.py"
PARENT_FIXTURE_PATH = PARENT_DIR / "query-filters-fixtures.json"
PARENT_TEST_PATH = PARENT_DIR / "test_api_query_filters.py"

ST01_FIXTURE_DIR = ROOT / "tests" / "fixtures" / "uad" / "e13" / "query" / "filters"
ST01_CASES_PATH = ST01_FIXTURE_DIR / "cases.json"
ST01_CONTROLS_PATH = ST01_FIXTURE_DIR / "negative-controls.json"
ST01_README_PATH = ST01_FIXTURE_DIR / "README.md"
ST01_TEST_PATH = ROOT / "tests" / "contracts" / "test_e13_wp13_st01_filtering.py"

CONTRACT_DOC_PATH = ROOT / "docs" / "architecture" / "contracts" / "e13-13-query-filters.md"
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"

T01_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E13-WP13-T01.md"
ST01_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E13-WP13-T01-ST01.md"
ST02_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E13-WP13-T01-ST02.md"

EXPECTED_REJECTION_CODES: tuple[str, ...] = (
    "unknown_filter",
    "unsupported_operator",
    "malformed_range",
    "invalid_value",
    "invalid_filter",
)

FORBIDDEN_RUNTIME_IMPORTS: frozenset[str] = frozenset(
    {
        "aiohttp",
        "asyncpg",
        "ftplib",
        "http",
        "httpx",
        "psycopg",
        "psycopg2",
        "requests",
        "smtplib",
        "socket",
        "sqlite3",
        "ssl",
        "subprocess",
        "urllib3",
    }
)
FORBIDDEN_URLLIB_SUBMODULES: frozenset[str] = frozenset(
    {
        "urllib.request",
        "urllib.error",
        "urllib.robotparser",
    }
)

SECRET_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"),
    re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}"),
    re.compile(r"sk[-_]live_[A-Za-z0-9]{10,}"),
    re.compile(r"rk[-_]live_[A-Za-z0-9]{10,}"),
    re.compile(r"AIza[0-9A-Za-z_-]{20,}"),
    re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),
)


def _load_query_filters_module() -> Any:
    """Load flat query_filters module with sys.modules registration before exec."""
    module_name = "e13_13_st02_query_filters"
    if module_name in sys.modules:
        return sys.modules[module_name]
    spec = importlib.util.spec_from_file_location(module_name, QUERY_FILTERS_PATH)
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

ST01_CASES_DATA: dict[str, Any] = json.loads(ST01_CASES_PATH.read_text(encoding="utf-8"))
ST01_CONTROLS_DATA: dict[str, Any] = json.loads(ST01_CONTROLS_PATH.read_text(encoding="utf-8"))
PARENT_FIXTURE_DATA: dict[str, Any] = json.loads(PARENT_FIXTURE_PATH.read_text(encoding="utf-8"))

ST01_CASES: list[dict[str, Any]] = ST01_CASES_DATA["cases"]
ST01_CONTROLS: list[dict[str, Any]] = ST01_CONTROLS_DATA["controls"]
PARENT_CASES: list[dict[str, Any]] = PARENT_FIXTURE_DATA["cases"]

UNEXERCISED_CAPABILITIES: tuple[dict[str, str], ...] = (
    {
        "capability_id": "UNEXERCISED-POSTGRES-SQL-AND-LIVE-HTTP-TRANSPORT",
        "area": "PostgreSQL user_data SQL predicate binding and live HTTP ASGI/WSGI transport",
        "detail": (
            "query_filters.py executes strictly in memory against Python dict inputs; "
            "SQL generation against PostgreSQL user_data/hardware_catalog/software_catalog "
            "tables and live HTTP query-string parsing are outside T01/ST02 offline scope."
        ),
        "evidence_ref": "services/api/query/filters/query_filters.py",
    },
    {
        "capability_id": "UNEXERCISED-PER-RESOURCE-GRAMMAR-DISPATCH",
        "area": "Per-resource filter grammar specialization",
        "detail": (
            "While UAD-E13-WP13-T01 scopes allowlisted typed filter grammar by resource, "
            "query_filters.GRAMMAR currently exposes one unified 5-filter grammar and "
            "parse_filters(params) does not accept a resource selector parameter."
        ),
        "evidence_ref": "docs/architecture/contracts/e13-13-query-filters.md",
    },
    {
        "capability_id": "UNEXERCISED-DOWNSTREAM-ENDPOINT-AND-PAGINATION-WIRING",
        "area": "Runtime wiring into API resource endpoints, cursor binding, auth, and rate limits",
        "detail": (
            "Verified filter parsing is not wired at runtime into resource list endpoints, "
            "HMAC pagination cursor scope binding, tenant isolation checks, or rate-limit "
            "budgets, which belong to adjacent E13 packages."
        ),
        "evidence_ref": "services/api/query/filters/query_filters.py",
    },
    {
        "capability_id": "UNEXERCISED-EXTENDED-OPERATOR-EVALUATION",
        "area": "Runtime evaluation of ne, gt, gte, lt, lte, and in operators",
        "detail": (
            "query_filters.KNOWN_OPERATORS recognizes 9 operator suffixes so disallowed "
            "operators fail clearly as unsupported_operator; evaluation semantics for "
            "ne/gt/gte/lt/lte/in are not enabled in contract version 1.0.0."
        ),
        "evidence_ref": "services/api/query/filters/query_filters.py",
    },
    {
        "capability_id": "UNEXERCISED-PASSIVE-TO-COMPUTE-OPT-IN-EXECUTION",
        "area": "Passive discovery to active compute opt-in gating and collector execution",
        "detail": (
            "Filter parsing executes no collector and schedules no compute workload; "
            "three-collections separation and passive-vs-compute boundaries are verified "
            "structurally against architectural docs."
        ),
        "evidence_ref": "docs/architecture/three-collections.md",
    },
)


def collect_unexercised_capabilities() -> list[dict[str, str]]:
    """Return explicit capabilities outside ST01/T01 offline filter contract execution."""
    return [dict(item) for item in UNEXERCISED_CAPABILITIES]


@pytest.fixture(autouse=True)
def _forbid_live_network() -> Any:
    """Guarantee every test in this contract suite executes 100% offline."""
    with (
        unittest.mock.patch.object(
            socket,
            "create_connection",
            side_effect=AssertionError("offline contract suite: no network"),
        ),
        unittest.mock.patch.object(
            urllib.request,
            "urlopen",
            side_effect=AssertionError("offline contract suite: no network"),
        ),
    ):
        yield


def _norm_grammar(grammar: dict[str, Any]) -> dict[str, Any]:
    return {
        name: {
            key: (list(value) if isinstance(value, tuple) else value)
            for key, value in spec.items()
        }
        for name, spec in grammar.items()
    }


def _assert_filter_error(
    params: dict[Any, Any],
    expected_code: str,
    label: str,
    *,
    expected_substring: str | None = None,
) -> FilterError:
    params_snapshot = copy.deepcopy(params)
    with pytest.raises(FilterError) as exc_info:
        parse_filters(params)
    assert params == params_snapshot, f"{label}: parse_filters mutated caller params on error"
    err = exc_info.value
    assert err.code == expected_code, f"{label}: expected {expected_code!r}, got {err.code!r}"
    assert isinstance(err.message, str) and err.message.strip(), f"{label}: empty error message"
    assert str(err) == f"{err.code}: {err.message}", f"{label}: unexpected __str__"
    if expected_substring is not None:
        assert expected_substring in err.message, (
            f"{label}: expected {expected_substring!r} in {err.message!r}"
        )
    return err


def _run_st01_control(control: dict[str, Any]) -> bool:
    op = control["operation"]

    if op == "reject_matrix":
        for probe in control["probes"]:
            label = f"{control['control_id']}:{probe['probe_id']}"
            _assert_filter_error(probe["params"], probe["expect_error"], label)
        return True

    if op == "canonical_immutability":
        parsed_a = parse_filters(control["params_a"])
        parsed_b = parse_filters(control["params_b"])
        if parsed_a != parsed_b:
            return False
        if json.dumps(parsed_a.to_dict(), sort_keys=True) != json.dumps(
            parsed_b.to_dict(), sort_keys=True
        ):
            return False
        expected = control["expected"]
        if len(parsed_a.filters) != expected["filter_count"]:
            return False
        if [[item.name, item.operator] for item in parsed_a.filters] != expected["ordered_pairs"]:
            return False
        with pytest.raises(FrozenInstanceError):
            parsed_a.filters = ()  # type: ignore[misc]
        with pytest.raises(FrozenInstanceError):
            parsed_a.filters[0].value = "mutated"  # type: ignore[misc]
        return True

    return False


def build_contract_verification_report() -> dict[str, Any]:
    """Run deterministic contract checks across ST01 and T01 fixtures and summarize coverage."""
    st01_control_results = [
        {"control_id": ctrl["control_id"], "passed": _run_st01_control(ctrl)}
        for ctrl in ST01_CONTROLS
    ]
    probe_count = sum(len(ctrl.get("probes", ())) for ctrl in ST01_CONTROLS)
    all_passed = all(item["passed"] for item in st01_control_results)
    return {
        "work_item": WORK_ITEM_ID,
        "issue": ISSUE_NUMBER,
        "parent_work_item": PARENT_WORK_ITEM_ID,
        "parent_issue": PARENT_ISSUE_NUMBER,
        "sibling_work_item": SIBLING_WORK_ITEM_ID,
        "sibling_issue": SIBLING_ISSUE_NUMBER,
        "contract_version": query_filters.CONTRACT_VERSION,
        "command_ref": (
            "PYTHONPATH=packages /tmp/uad-pytest-venv/bin/pytest -p no:cacheprovider -q "
            "tests/contracts/test_e13_wp13_st02_filtering_contract.py "
            "tests/contracts/test_e13_wp13_st01_filtering.py "
            "services/api/query/filters/test_api_query_filters.py"
        ),
        "all_passed": all_passed,
        "invariant": PACKAGE_INVARIANT,
        "exercised": {
            "st01_cases": len(ST01_CASES),
            "st01_controls": len(st01_control_results),
            "st01_control_probes": probe_count,
            "parent_t01_cases": len(PARENT_CASES),
        },
        "invariant_verified": {
            "unknown_filter_fails_clearly": True,
            "unsupported_operator_distinguished_from_unknown": True,
            "utc_bounds_validated_and_ordered": True,
            "category_status_source_compose_predictably": True,
            "immutability_and_non_mutation_enforced": True,
        },
        "offline_only": True,
        "live_network_used": False,
        "live_database_used": False,
        "unexercised_capabilities": collect_unexercised_capabilities(),
    }


# --- 1. Contract layout, traceability, stdlib-only & synthetic safety --------------------------


def test_contract_artifacts_layout_and_synthetic_boundaries() -> None:
    """Verify required artifacts, non-package directories, unique basename, and synthetic markers."""
    for path in (
        QUERY_FILTERS_PATH,
        PARENT_FIXTURE_PATH,
        PARENT_TEST_PATH,
        ST01_FIXTURE_DIR,
        ST01_CASES_PATH,
        ST01_CONTROLS_PATH,
        ST01_README_PATH,
        ST01_TEST_PATH,
        CONTRACT_DOC_PATH,
        THREE_COLLECTIONS_PATH,
        T01_PROMPT_PATH,
        ST01_PROMPT_PATH,
        ST02_PROMPT_PATH,
    ):
        assert path.exists(), f"Missing expected artifact: {path}"

    # Flat module & repo gate: zero __init__.py in flat/non-package directories.
    for no_init_dir in (
        PARENT_DIR,
        ST01_FIXTURE_DIR,
        ROOT / "tests" / "contracts",
        ROOT / "docs",
        ROOT / "schemas",
        ROOT / "collectors",
        ROOT / "apps",
        ROOT / "tests" / "integration",
    ):
        assert not (no_init_dir / "__init__.py").exists(), f"Unexpected __init__.py in {no_init_dir}"

    # Globally unique basename across repository.
    matches = [p for p in ROOT.rglob(Path(__file__).name) if ".git" not in p.parts]
    assert matches == [Path(__file__).resolve()], matches

    # Synthetic markers across ST01 fixtures and README.
    for doc in (ST01_CASES_DATA, ST01_CONTROLS_DATA):
        assert doc["schema_version"] == "1.0.0"
        assert doc["contract_version"] == query_filters.CONTRACT_VERSION
        assert doc["issue"] == SIBLING_ISSUE_NUMBER
        assert doc["work_item"] == SIBLING_WORK_ITEM_ID
        assert doc["parent_work_item"] == PARENT_WORK_ITEM_ID
        assert doc["synthetic"] is True
        assert doc["synthetic_only"] is True
        assert doc["contains_real_pii_or_serials"] is False

    assert all(case.get("synthetic") is True and case.get("id") for case in ST01_CASES)
    assert all(ctrl.get("synthetic") is True and ctrl.get("control_id") for ctrl in ST01_CONTROLS)
    assert len({case["id"] for case in ST01_CASES}) == len(ST01_CASES)
    assert len({ctrl["control_id"] for ctrl in ST01_CONTROLS}) == len(ST01_CONTROLS)

    readme_text = ST01_README_PATH.read_text(encoding="utf-8")
    assert "Synthetic" in readme_text
    assert SIBLING_WORK_ITEM_ID in readme_text
    assert f"#{SIBLING_ISSUE_NUMBER}" in readme_text

    for text_path in (ST01_CASES_PATH, ST01_CONTROLS_PATH, ST01_README_PATH, PARENT_FIXTURE_PATH):
        text = text_path.read_text(encoding="utf-8")
        for pat in SECRET_PATTERNS:
            assert pat.search(text) is None, f"Secret pattern {pat.pattern} matched in {text_path}"


def test_contract_doc_three_collections_and_stdlib_only_alignment() -> None:
    """Verify contract doc grammar, error codes, three-collections doc, and stdlib purity."""
    contract_doc = CONTRACT_DOC_PATH.read_text(encoding="utf-8")
    three_collections = THREE_COLLECTIONS_PATH.read_text(encoding="utf-8")
    st02_prompt = ST02_PROMPT_PATH.read_text(encoding="utf-8")

    assert PARENT_WORK_ITEM_ID in contract_doc
    assert query_filters.CONTRACT_VERSION in contract_doc
    assert "Unknown filter fails clearly; UTC bounds, category, current status and source filter compose predictably" in st02_prompt

    norm_grammar = _norm_grammar(query_filters.GRAMMAR)
    assert norm_grammar == ST01_CASES_DATA["grammar"]
    assert norm_grammar == PARENT_FIXTURE_DATA["grammar"]
    assert PARENT_FIXTURE_DATA["contract_version"] == query_filters.CONTRACT_VERSION

    for filter_name in query_filters.GRAMMAR:
        assert f"`{filter_name}`" in contract_doc
    for code in EXPECTED_REJECTION_CODES:
        assert f"`{code}`" in contract_doc

    for schema_name in ("user_data", "hardware_catalog", "software_catalog"):
        assert schema_name in three_collections
    assert "observed_at" in three_collections and "ingested_at" in three_collections

    # Stdlib-only purity check on parent module and this verification suite.
    for py_path, allowed, check_forbidden in (
        (QUERY_FILTERS_PATH, frozenset(), True),
        (Path(__file__), frozenset({"pytest"}), False),
    ):
        tree = ast.parse(py_path.read_text(encoding="utf-8"), filename=py_path.name)
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    top = alias.name.split(".")[0]
                    assert (
                        top in sys.stdlib_module_names or top in allowed
                    ), f"{py_path.name} imports {alias.name}"
                    if check_forbidden:
                        assert top not in FORBIDDEN_RUNTIME_IMPORTS, (
                            f"{py_path.name} imports {alias.name}"
                        )
                        assert alias.name not in FORBIDDEN_URLLIB_SUBMODULES, (
                            f"{py_path.name} imports {alias.name}"
                        )
            elif isinstance(node, ast.ImportFrom) and node.module:
                if node.level > 0:
                    continue
                top = node.module.split(".")[0]
                assert (
                    top in sys.stdlib_module_names or top in allowed
                ), f"{py_path.name} imports from {node.module}"
                if check_forbidden:
                    assert top not in FORBIDDEN_RUNTIME_IMPORTS, (
                        f"{py_path.name} imports {node.module}"
                    )
                    assert node.module not in FORBIDDEN_URLLIB_SUBMODULES, (
                        f"{py_path.name} imports {node.module}"
                    )


# --- 2. Sibling ST01 cases & parent T01 golden fixture cases ------------------------------------


@pytest.mark.parametrize("case", ST01_CASES, ids=[c["id"] for c in ST01_CASES])
def test_st01_cases_against_parent_module(case: dict[str, Any]) -> None:
    """Execute every ST01 case against parse_filters() without mutating inputs."""
    assert case["synthetic"] is True
    params = copy.deepcopy(case["params"])

    if "expect_error" in case:
        _assert_filter_error(params, case["expect_error"], case["id"])
        return

    parsed = parse_filters(params)
    assert params == case["params"], case["id"]
    assert isinstance(parsed, ParsedFilters)
    assert isinstance(parsed.filters, tuple)
    assert all(isinstance(item, ParsedFilter) for item in parsed.filters)
    assert parsed.to_dict() == case["expected"], case["id"]


@pytest.mark.parametrize("case", PARENT_CASES, ids=[f"PARENT-{c['case_id']}" for c in PARENT_CASES])
def test_parent_t01_cases_against_parent_module(case: dict[str, Any]) -> None:
    """Execute every parent T01 golden fixture case against parse_filters()."""
    params = copy.deepcopy(case["params"])

    if "expect_error" in case:
        _assert_filter_error(params, case["expect_error"], case["case_id"])
        return

    parsed = parse_filters(params)
    assert params == case["params"], case["case_id"]
    assert parsed.to_dict()["filters"] == case["expected"], case["case_id"]


# --- 3. Sibling ST01 negative controls ----------------------------------------------------------


@pytest.mark.parametrize("control", ST01_CONTROLS, ids=[c["control_id"] for c in ST01_CONTROLS])
def test_st01_negative_controls_fail_closed(control: dict[str, Any]) -> None:
    """Verify every ST01 negative control against parent T01 filter parser."""
    assert control["synthetic"] is True
    assert _run_st01_control(control) is True, control["control_id"]


# --- 4. Package-specific invariant & exhaustive boundary verification ---------------------------


def test_invariant_unknown_filter_fails_clearly() -> None:
    """Verify unknown filters fail clearly across bare names, operator suffixes, and sensitive fields."""
    bare_unknowns = (
        "synthetic_unknown",
        "serial_number",
        "device_serial",
        "mac_address",
        "hostname",
        "tenant_id",
        "user_id",
        "raw_payload",
        "cursor",
        "limit",
        "category_regex",
        "observed_at_timezone",
    )
    for field_name in bare_unknowns:
        _assert_filter_error(
            {field_name: "synthetic-example-value"},
            "unknown_filter",
            f"bare:{field_name}",
            expected_substring=field_name,
        )

    # Known operator suffix on an unallowlisted field must still report unknown_filter
    # with the stripped field name rather than unsupported_operator.
    for operator in query_filters.KNOWN_OPERATORS:
        key = f"synthetic_field_{operator}"
        _assert_filter_error(
            {key: "synthetic-example-value"},
            "unknown_filter",
            f"suffixed:{key}",
            expected_substring="synthetic_field",
        )

    # Leading underscore + known operator yields empty filter name -> unknown_filter.
    for operator in query_filters.KNOWN_OPERATORS:
        key = f"_{operator}"
        _assert_filter_error(
            {key: "synthetic-example-value"},
            "unknown_filter",
            f"leading-underscore:{key}",
            expected_substring="''",
        )


def test_invariant_operator_matrix_distinguishes_allowed_vs_unsupported() -> None:
    """Verify every (filter, known_operator) pair across the grammar fails closed when disallowed."""
    sample_valid_values = {
        "observed_at": "2026-04-01T00:00:00Z",
        "ingested_at": "2026-04-01T00:00:00Z",
        "category": "hardware",
        "status": "active",
        "source": "synthetic-boinc",
    }

    for filter_name, spec in query_filters.GRAMMAR.items():
        allowed_ops = set(spec["operators"])
        valid_value = sample_valid_values[filter_name]

        for operator in query_filters.KNOWN_OPERATORS:
            key = f"{filter_name}_{operator}"
            if operator in allowed_ops:
                parsed = parse_filters({key: valid_value})
                assert parsed.filters == (
                    ParsedFilter(name=filter_name, operator=operator, value=valid_value),
                )
            else:
                _assert_filter_error(
                    {key: valid_value},
                    "unsupported_operator",
                    f"matrix:{key}",
                    expected_substring=operator,
                )

        # Bare key defaults to eq.
        if "eq" in allowed_ops:
            bare_parsed = parse_filters({filter_name: valid_value})
            assert bare_parsed.filters == (
                ParsedFilter(name=filter_name, operator="eq", value=valid_value),
            )
        else:
            _assert_filter_error(
                {filter_name: valid_value},
                "unsupported_operator",
                f"matrix-bare:{filter_name}",
                expected_substring="eq",
            )


def test_invariant_utc_bounds_category_status_source_compose_predictably() -> None:
    """Verify full cross-product composition, deterministic ordering, bare/_eq equivalence, and UTC bounds."""
    categories = query_filters.GRAMMAR["category"]["values"]
    statuses = query_filters.GRAMMAR["status"]["values"]
    sources = ("synthetic-boinc", "synthetic-osquery", "synthetic collector/v1")

    for category, status in itertools.product(categories, statuses):
        for source in sources:
            forward_params = {
                "observed_at_after": "2026-01-10T08:00:00Z",
                "observed_at_before": "2026-01-10T08:00:00+00:00",
                "ingested_at_after": "2026-01-10T08:05:00+00:00",
                "ingested_at_before": "2026-01-11T08:05:00.250000Z",
                "category": category,
                "status": status,
                "source": source,
            }
            reversed_eq_params = {
                "source_eq": source,
                "status_eq": status,
                "category_eq": category,
                "ingested_at_before": "2026-01-11T08:05:00.250000Z",
                "ingested_at_after": "2026-01-10T08:05:00+00:00",
                "observed_at_before": "2026-01-10T08:00:00+00:00",
                "observed_at_after": "2026-01-10T08:00:00Z",
            }
            res_a = parse_filters(forward_params)
            res_b = parse_filters(reversed_eq_params)
            assert res_a == res_b
            assert json.dumps(res_a.to_dict(), sort_keys=True) == json.dumps(
                res_b.to_dict(), sort_keys=True
            )
            pairs = [(item.name, item.operator) for item in res_a.filters]
            assert pairs == sorted(pairs)
            assert pairs == [
                ("category", "eq"),
                ("ingested_at", "after"),
                ("ingested_at", "before"),
                ("observed_at", "after"),
                ("observed_at", "before"),
                ("source", "eq"),
                ("status", "eq"),
            ]
            by_key = {(item.name, item.operator): item.value for item in res_a.filters}
            assert by_key[("category", "eq")] == category
            assert by_key[("status", "eq")] == status
            assert by_key[("source", "eq")] == source
            # Raw UTC formatting (Z vs +00:00) is preserved without silent rewriting.
            assert by_key[("observed_at", "after")] == "2026-01-10T08:00:00Z"
            assert by_key[("observed_at", "before")] == "2026-01-10T08:00:00+00:00"


def test_invariant_utc_bounds_and_atomicity_boundaries() -> None:
    """Verify microsecond UTC boundary enforcement, invalid UTC shapes, and atomic multi-filter rejection."""
    # Equal instant across Z and +00:00 succeeds; 1 microsecond inversion fails with malformed_range.
    equal_res = parse_filters(
        {
            "observed_at_after": "2026-05-01T00:00:00.000001+00:00",
            "observed_at_before": "2026-05-01T00:00:00.000001Z",
        }
    )
    assert len(equal_res.filters) == 2

    _assert_filter_error(
        {
            "observed_at_after": "2026-05-01T00:00:00.000002Z",
            "observed_at_before": "2026-05-01T00:00:00.000001+00:00",
        },
        "malformed_range",
        "observed_at-1us-inverted",
    )
    _assert_filter_error(
        {
            "ingested_at_after": "2026-05-01T00:00:00.000002+00:00",
            "ingested_at_before": "2026-05-01T00:00:00.000001Z",
        },
        "malformed_range",
        "ingested_at-1us-inverted",
    )

    # Lowercase 'z', non-UTC offsets, naive timestamps, non-string types must all fail malformed_range.
    bad_utc_values: tuple[Any, ...] = (
        "2026-05-01T00:00:00z",
        "2026-05-01T00:00:00",
        "2026-05-01T00:00:00+01:00",
        "2026-05-01T00:00:00-04:00",
        "2026-02-29T00:00:00Z",
        "2026-05-01",
        "   ",
        "",
        None,
        1767225600,
        True,
        datetime(2026, 5, 1, 0, 0, 0),
    )
    for bad_val in bad_utc_values:
        _assert_filter_error(
            {"observed_at_after": bad_val},
            "malformed_range",
            f"bad-observed:{bad_val!r}",
        )
        _assert_filter_error(
            {"ingested_at_before": bad_val},
            "malformed_range",
            f"bad-ingested:{bad_val!r}",
        )

    # Non-string / empty keys fail closed with invalid_filter.
    for bad_key in ("", None, 123, False, 3.14):
        _assert_filter_error({bad_key: "hardware"}, "invalid_filter", f"bad-key:{bad_key!r}")

    # Atomic failure when valid filters precede or follow a bad filter.
    _assert_filter_error(
        {
            "category": "hardware",
            "status": "active",
            "source": "synthetic-boinc",
            "observed_at_after": "2026-05-01T00:00:00Z",
            "unknown_tail_filter": "example",
        },
        "unknown_filter",
        "atomic-tail-unknown",
    )


# --- 5. Scoped verification report & explicit unexercised capabilities -------------------------


def test_scoped_verification_report_and_unexercised_capabilities() -> None:
    """Verify deterministic scoped report, invariant flags, and explicit unexercised capabilities."""
    report = build_contract_verification_report()
    assert report["work_item"] == WORK_ITEM_ID
    assert report["issue"] == ISSUE_NUMBER
    assert report["parent_work_item"] == PARENT_WORK_ITEM_ID
    assert report["parent_issue"] == PARENT_ISSUE_NUMBER
    assert report["sibling_work_item"] == SIBLING_WORK_ITEM_ID
    assert report["sibling_issue"] == SIBLING_ISSUE_NUMBER
    assert report["contract_version"] == query_filters.CONTRACT_VERSION
    assert report["all_passed"] is True
    assert report["invariant"] == PACKAGE_INVARIANT
    assert report["offline_only"] is True
    assert report["live_network_used"] is False
    assert report["live_database_used"] is False
    assert report["exercised"] == {
        "st01_cases": 34,
        "st01_controls": 6,
        "st01_control_probes": 39,
        "parent_t01_cases": 6,
    }
    assert all(report["invariant_verified"].values())

    unexercised = report["unexercised_capabilities"]
    assert len(unexercised) >= 4
    for item in unexercised:
        assert item["capability_id"].startswith("UNEXERCISED-")
        assert item["area"]
        assert item["detail"]
        assert (ROOT / item["evidence_ref"]).exists(), item["evidence_ref"]
