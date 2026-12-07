"""Offline stdlib-only contract verification suite for UAD-E13-WP12-T01-ST02 (#996).

Verifies the E13-12 Search Query API contract
(``docs/architecture/contracts/e13-12-search-query.md``) and parent T01
implementation (``services/api/search/query/search_query.py``, #971) against the
sibling ST01 synthetic fixtures under ``tests/fixtures/uad/e13/search/query/``
(#995) and the parent T01 fixtures under
``services/api/search/query/search-query-fixtures.json``.

Package-specific invariant verified:
    Return typed results from only requested plane; bound query length and
    reject unsupported syntax.

Python 3.12+ standard library only (plus pytest runner), 100% offline, zero
network I/O, synthetic data only. Records explicit unexercised capabilities
without mutating existing parent code or fixtures.
"""

from __future__ import annotations

import ast
import copy
import importlib.util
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
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

WORK_ITEM_ID = "UAD-E13-WP12-T01-ST02"
ISSUE_NUMBER = 996
PARENT_WORK_ITEM_ID = "UAD-E13-WP12-T01"
PARENT_ISSUE_NUMBER = 971
SIBLING_WORK_ITEM_ID = "UAD-E13-WP12-T01-ST01"
SIBLING_ISSUE_NUMBER = 995

PACKAGE_INVARIANT = (
    "Return typed results from only requested plane; "
    "bound query length and reject unsupported syntax."
)

API_DIR = ROOT / "services" / "api" / "search" / "query"
API_MODULE_PATH = API_DIR / "search_query.py"
PARENT_FIXTURE_PATH = API_DIR / "search-query-fixtures.json"
PARENT_TEST_PATH = API_DIR / "test_api_search_query.py"

ST01_FIXTURE_DIR = ROOT / "tests" / "fixtures" / "uad" / "e13" / "search" / "query"
ST01_CASES_PATH = ST01_FIXTURE_DIR / "cases.json"
ST01_CONTROLS_PATH = ST01_FIXTURE_DIR / "negative-controls.json"
ST01_README_PATH = ST01_FIXTURE_DIR / "README.md"
ST01_TEST_PATH = ROOT / "tests" / "contracts" / "test_e13_wp12_st01_search_apis.py"

CONTRACT_DOC_PATH = ROOT / "docs" / "architecture" / "contracts" / "e13-12-search-query.md"
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"
SQL_INDEX_PATH = ROOT / "database" / "search" / "index" / "search_index.sql"

T01_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E13-WP12-T01.md"
ST01_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E13-WP12-T01-ST01.md"
ST02_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E13-WP12-T01-ST02.md"

SYNTHETIC_TENANT_A = "a1111111-1111-4111-8111-111111111111"
SYNTHETIC_TENANT_B = "b2222222-2222-4222-8222-222222222222"
SYNTHETIC_REQUEST_ID = "synthetic-e13-wp12-st02-req-996"

RESULT_PROJECTION_KEYS = frozenset(
    {"type", "plane", "id", "display_name", "matched_fields", "match", "score"}
)
FORBIDDEN_RESULT_KEYS = frozenset(
    {
        "tenant_id",
        "fields",
        "_normalized",
        "serial_number",
        "hostname",
        "mac_address",
        "ip_address",
        "local_username",
        "device_uuid",
        "raw_payload",
    }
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
        "sqlite3",
        "ssl",
        "subprocess",
        "urllib3",
    }
)
FORBIDDEN_URLLIB_SUBMODULES: frozenset[str] = frozenset(
    {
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

UNEXERCISED_CAPABILITIES: tuple[dict[str, str], ...] = (
    {
        "capability_id": "UNEXERCISED-SEARCH-ROUTE-TABLE-ENTRY",
        "area": "Dedicated search route in E13-01 boundaries.ROUTE_RULES",
        "detail": (
            "As recorded in docs/architecture/contracts/e13-12-search-query.md "
            "Section 9 (Open items: Search route), boundaries.ROUTE_RULES has no "
            "dedicated search route yet; authorization currently checks each "
            "result type's own E13-01 route via TYPE_ROUTE."
        ),
        "evidence_ref": "docs/architecture/contracts/e13-12-search-query.md",
        "contract_section": "9. Open items",
        "contract_keyword": "search route",
    },
    {
        "capability_id": "UNEXERCISED-PER-ROLE-FIELD-SCOPING",
        "area": "Per-role device and field scoping (#519) on private_user_device search",
        "detail": (
            "As recorded in Section 9 (Open items: Per-role scoping), inventory "
            "search currently exposes every device and installation of the tenant "
            "to principals holding tenant:read without #519 per-role field/device filtering."
        ),
        "evidence_ref": "docs/architecture/contracts/e13-12-search-query.md",
        "contract_section": "9. Open items",
        "contract_keyword": "per-role scoping",
    },
    {
        "capability_id": "UNEXERCISED-POSTGRES-TRIGRAM-AND-RLS-EXECUTION",
        "area": "Live PostgreSQL 16 #1024 trigram/identifier indexes, forced RLS, and HTTP server",
        "detail": (
            "As recorded in Section 9 (Open items: Production backing), this suite "
            "exercises the offline in-memory SearchIndex reference rather than live "
            "PostgreSQL pg_trgm/btree_gin queries under user_data FORCE ROW LEVEL SECURITY "
            "or a live ASGI/WSGI HTTP server."
        ),
        "evidence_ref": "docs/architecture/contracts/e13-12-search-query.md",
        "contract_section": "9. Open items",
        "contract_keyword": "production backing",
    },
    {
        "capability_id": "UNEXERCISED-CURSOR-PAGINATION",
        "area": "E13-01 cursor pagination for search result sets",
        "detail": (
            "As recorded in Section 9 (Open items: Pagination), cursor pagination is "
            "excluded from this contract; responses are bounded only by limit (1..50) "
            "with truncated/total indicators."
        ),
        "evidence_ref": "docs/architecture/contracts/e13-12-search-query.md",
        "contract_section": "9. Open items",
        "contract_keyword": "pagination",
    },
    {
        "capability_id": "UNEXERCISED-MEASURED-QUERY-BOUNDS-TUNING",
        "area": "Production workload benchmarking for provisional query bounds",
        "detail": (
            "As recorded in Section 9 (Open items: Measured bounds), MAX_QUERY_LENGTH=200, "
            "RAW_LENGTH_CAP=800, MAX_TERMS=8, MIN_TERM_LENGTH=2, and MAX_LIMIT=50 are "
            "verified at their contract boundaries but have not been benchmarked against "
            "live production traffic."
        ),
        "evidence_ref": "docs/architecture/contracts/e13-12-search-query.md",
        "contract_section": "9. Open items",
        "contract_keyword": "measured bounds",
    },
    {
        "capability_id": "UNEXERCISED-RARE-UNICODE-SQL-PARITY",
        "area": "Rare Unicode symbol and uncomposed combining-mark SQL regex parity",
        "detail": (
            "As noted in Section 3 (Normalization), Python re '[\\W_]+' and PostgreSQL "
            "'[[:punct:][:space:]]+' may diverge on rare symbols or uncomposed combining "
            "marks; offline verification covers ASCII, full-width NFKC, and accented inputs."
        ),
        "evidence_ref": "docs/architecture/contracts/e13-12-search-query.md",
        "contract_section": "3. Normalization and matching",
        "contract_keyword": "combining marks",
    },
)


def load_search_module(source: str | None = None, name: str = "search_query_996") -> Any:
    """Load search_query.py cleanly, registering sys.modules before exec_module."""
    spec = importlib.util.spec_from_file_location(name, API_MODULE_PATH)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Unable to load module {name} from {API_MODULE_PATH}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    if source is None:
        spec.loader.exec_module(mod)
    else:
        mod.__file__ = str(API_MODULE_PATH)
        exec(compile(source, str(API_MODULE_PATH), "exec"), mod.__dict__)
    return mod


from services.api.architecture.contracts import (  # noqa: E402
    api_errors,
    boundaries,
    request_context,
)

sq = load_search_module()

CONTRACT_DOC = CONTRACT_DOC_PATH.read_text(encoding="utf-8")
THREE_COLLECTIONS_DOC = THREE_COLLECTIONS_PATH.read_text(encoding="utf-8")
SQL_INDEX_DOC = SQL_INDEX_PATH.read_text(encoding="utf-8")

ST01_CASES_DATA: dict[str, Any] = sq.load_fixture(ST01_CASES_PATH)
ST01_CONTROLS_DATA: dict[str, Any] = json.loads(ST01_CONTROLS_PATH.read_text(encoding="utf-8"))
PARENT_FIXTURE_DATA: dict[str, Any] = sq.load_fixture(PARENT_FIXTURE_PATH)

ST01_CASES: list[dict[str, Any]] = ST01_CASES_DATA["cases"]
ST01_CASES_BY_ID: dict[str, dict[str, Any]] = {case["id"]: case for case in ST01_CASES}
ST01_CONTROLS: list[dict[str, Any]] = ST01_CONTROLS_DATA["controls"]
ST01_CONTROLS_BY_ID: dict[str, dict[str, Any]] = {
    ctrl["control_id"]: ctrl for ctrl in ST01_CONTROLS
}
PARENT_CASES: list[dict[str, Any]] = PARENT_FIXTURE_DATA["cases"]
PARENT_CASES_BY_ID: dict[str, dict[str, Any]] = {case["name"]: case for case in PARENT_CASES}


@pytest.fixture(autouse=True)
def _forbid_live_network() -> Any:
    """Guarantee every test in this contract suite executes 100% offline."""
    with (
        unittest.mock.patch.object(
            socket,
            "create_connection",
            side_effect=AssertionError("offline contract suite: live network forbidden"),
        ),
        unittest.mock.patch.object(
            urllib.request,
            "urlopen",
            side_effect=AssertionError("offline contract suite: live network forbidden"),
        ),
    ):
        yield


def _extract_section(doc: str, heading: str) -> str:
    pattern = rf"^## {re.escape(heading)}\n(.*?)(?=^## |\Z)"
    match = re.search(pattern, doc, re.M | re.S)
    assert match is not None, f"Missing section '## {heading}' in contract document"
    return match.group(1)


def _resolve_query(req: dict[str, Any]) -> str:
    if "query_repeat" in req:
        spec = req["query_repeat"]
        return spec["char"] * spec["count"]
    return req["query"]


def _execute_search_case(
    case: dict[str, Any],
    *,
    module: Any = sq,
    index: Any = None,
    fixture_data: dict[str, Any] = ST01_CASES_DATA,
    request_prefix: str = "synthetic-e13-wp12-st02",
) -> tuple[Any, str]:
    req = case["request"]
    case_key = case.get("id") or case["name"]
    request_id = f"{request_prefix}-{case_key}"[:120]
    plane = module.Plane(req["plane"])
    context = request_context.RequestContext(
        request_id=request_id,
        plane=plane,
        tenant_id=req["tenant_id"],
    )
    active_index = index or module.index_from_fixture(fixture_data)
    response = module.search(
        active_index,
        context=context,
        principal_kind=boundaries.PrincipalKind(req["principal_kind"]),
        scopes=set(req["scopes"]),
        principal_tenant_id=req["principal_tenant_id"],
        query=_resolve_query(req),
        limit=req.get("limit", module.DEFAULT_LIMIT),
    )
    return response, request_id


def _summarize_outcome(response: Any) -> dict[str, Any]:
    doc = response.document
    if response.http_status == 200:
        return {
            "status": 200,
            "ids": [item["id"] for item in doc["results"]],
            "ambiguous": doc["ambiguous"],
            "total": doc["total"],
        }
    out: dict[str, Any] = {"status": response.http_status, "code": doc["code"]}
    reason = doc.get("details", {}).get("reason")
    if reason is not None:
        out["reason"] = reason
    return out


def _assert_response_envelope(
    response: Any,
    *,
    request_id: str,
    plane: Any,
    limit: int,
    module: Any = sq,
) -> None:
    assert response.headers["X-Request-Id"] == request_id
    doc = response.document
    if response.http_status == 200:
        assert response.headers["Content-Type"] == "application/json"
        assert doc["contract_version"] == module.CONTRACT_VERSION
        assert doc["plane"] == plane.value
        assert doc["limit"] == limit
        assert set(doc) == {
            "contract_version",
            "plane",
            "types_searched",
            "query",
            "limit",
            "results",
            "total",
            "truncated",
            "ambiguous",
            "top_candidates",
        }
        assert set(doc["types_searched"]) <= set(module.TYPES[plane])
        for item in doc["results"]:
            assert set(item) == RESULT_PROJECTION_KEYS
            assert not (FORBIDDEN_RESULT_KEYS & set(item))
            assert item["plane"] == plane.value
            assert item["type"] in module.TYPES[plane]
            assert item["type"] in doc["types_searched"]
            assert item["match"] in {"exact", "prefix", "contains"}
            assert isinstance(item["score"], int) and item["score"] >= 1
    else:
        assert response.headers["Content-Type"] == api_errors.PROBLEM_MEDIA_TYPE
        api_errors.validate_problem_document(doc)
        assert doc["request_id"] == request_id
        assert "data" not in doc


def build_contract_verification_report() -> dict[str, Any]:
    """Build deterministic scoped verification report for UAD-E13-WP12-T01-ST02."""
    return {
        "work_item": WORK_ITEM_ID,
        "issue": ISSUE_NUMBER,
        "parent_work_item": PARENT_WORK_ITEM_ID,
        "parent_issue": PARENT_ISSUE_NUMBER,
        "sibling_work_item": SIBLING_WORK_ITEM_ID,
        "sibling_fixture_issue": SIBLING_ISSUE_NUMBER,
        "contract": ST01_CASES_DATA["contract"],
        "contract_version": sq.CONTRACT_VERSION,
        "invariant": PACKAGE_INVARIANT,
        "planes": [plane.value for plane in sq.Plane],
        "types_by_plane": {plane.value: list(types) for plane, types in sq.TYPES.items()},
        "qualifiers_by_plane": {
            plane.value: list(quals) for plane, quals in sq.QUALIFIERS.items()
        },
        "bounds": {
            "max_query_length": sq.MAX_QUERY_LENGTH,
            "raw_length_cap": sq.RAW_LENGTH_CAP,
            "max_terms": sq.MAX_TERMS,
            "min_term_length": sq.MIN_TERM_LENGTH,
            "default_limit": sq.DEFAULT_LIMIT,
            "max_limit": sq.MAX_LIMIT,
        },
        "exercised": {
            "st01_cases": len(ST01_CASES),
            "st01_negative_controls": len(ST01_CONTROLS),
            "parent_cases": len(PARENT_CASES),
            "mutation_controls": len(
                ST01_CONTROLS_BY_ID["NC-SRCH-006-REFERENCE-MODULE-MUTATIONS"]["mutations"]
            ),
        },
        "offline_only": True,
        "live_network_used": False,
        "live_database_used": False,
        "unexercised_capabilities": [dict(item) for item in UNEXERCISED_CAPABILITIES],
    }


# --- 1. Contract documentation, layout, three-collections & stdlib purity ----


def test_contract_doc_layout_three_collections_and_stdlib_purity() -> None:
    for required_path in (
        CONTRACT_DOC_PATH,
        THREE_COLLECTIONS_PATH,
        SQL_INDEX_PATH,
        API_MODULE_PATH,
        PARENT_FIXTURE_PATH,
        PARENT_TEST_PATH,
        ST01_FIXTURE_DIR,
        ST01_CASES_PATH,
        ST01_CONTROLS_PATH,
        ST01_README_PATH,
        ST01_TEST_PATH,
        T01_PROMPT_PATH,
        ST01_PROMPT_PATH,
        ST02_PROMPT_PATH,
    ):
        assert required_path.exists(), required_path

    # Repo layout gate: zero __init__.py in tests/contracts/, fixture dir, or services/api/search/.
    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()
    assert not (ST01_FIXTURE_DIR / "__init__.py").exists()
    assert not list((ROOT / "services" / "api" / "search").rglob("__init__.py"))

    # Globally unique basenames across repository.
    for filename in (
        "search_query.py",
        "test_api_search_query.py",
        "search-query-fixtures.json",
        "e13-12-search-query.md",
        "test_e13_wp12_st02_search_apis_contract.py",
    ):
        matches = [p for p in ROOT.rglob(filename) if ".git" not in p.parts]
        assert len(matches) == 1, (filename, matches)

    # Contract doc and work-item cross-references.
    for token in (
        "UAD-E13-WP12-T01",
        "#971",
        "#995",
        "#996",
        "#1024",
        "`tests/fixtures/uad/e13/search/query/`",
        "`tests/contracts/uad/e13/search/query/`",
    ):
        assert token in CONTRACT_DOC, token

    # Three-collections and SQL index separation alignment.
    for schema_name in ("user_data", "hardware_catalog", "software_catalog"):
        assert schema_name in THREE_COLLECTIONS_DOC
        assert f"{schema_name}.normalize_search_text" in SQL_INDEX_DOC
    assert "NFKC" in SQL_INDEX_DOC
    assert "'ABCDEFGHIJKLMNOPQRSTUVWXYZ'" in SQL_INDEX_DOC
    assert "FORCE ROW LEVEL SECURITY" in SQL_INDEX_DOC

    # Synthetic labeling and secret hygiene on fixtures and sources.
    for data in (ST01_CASES_DATA, ST01_CONTROLS_DATA):
        assert data["issue"] == SIBLING_ISSUE_NUMBER
        assert data["work_item"] == SIBLING_WORK_ITEM_ID
        assert data["parent_work_item"] == PARENT_WORK_ITEM_ID
        assert data["contract"] == "uad.e13.search.query"
        assert data["contract_version"] == sq.CONTRACT_VERSION
        assert data["synthetic"] is True
        assert data["synthetic_only"] is True
        assert data["contains_real_pii_or_serials"] is False
    assert PARENT_FIXTURE_DATA["synthetic"] is True

    for artifact in (
        ST01_CASES_PATH,
        ST01_CONTROLS_PATH,
        PARENT_FIXTURE_PATH,
        API_MODULE_PATH,
        Path(__file__),
    ):
        text = artifact.read_text(encoding="utf-8")
        for rx in SECRET_PATTERNS:
            assert rx.search(text) is None, (artifact.name, rx.pattern)

    # Stdlib-only purity check (plus services/ and pytest in test files).
    for py_path, allowed in (
        (API_MODULE_PATH, {"services"}),
        (Path(__file__), {"services", "pytest"}),
    ):
        tree = ast.parse(py_path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    top = alias.name.split(".")[0]
                    assert top in sys.stdlib_module_names or top in allowed, (
                        py_path.name,
                        alias.name,
                    )
                    if py_path == API_MODULE_PATH:
                        assert top not in FORBIDDEN_RUNTIME_IMPORTS, (py_path.name, top)
                        assert alias.name not in FORBIDDEN_URLLIB_SUBMODULES
            elif isinstance(node, ast.ImportFrom) and node.module:
                top = node.module.split(".")[0]
                assert top in sys.stdlib_module_names or top in allowed, (
                    py_path.name,
                    node.module,
                )
                if py_path == API_MODULE_PATH:
                    assert top not in FORBIDDEN_RUNTIME_IMPORTS, (py_path.name, top)
                    assert node.module not in FORBIDDEN_URLLIB_SUBMODULES


# --- 2. Sibling ST01 cases & parent T01 fixture cases ------------------------


@pytest.mark.parametrize("case", ST01_CASES, ids=[c["id"] for c in ST01_CASES])
def test_st01_cases_against_parent_search_module(case: dict[str, Any]) -> None:
    response, request_id = _execute_search_case(case, fixture_data=ST01_CASES_DATA)
    expected = case["expected"]
    req = case["request"]
    plane = sq.Plane(req["plane"])
    limit = req.get("limit", sq.DEFAULT_LIMIT)

    assert response.http_status == expected["status"], case["id"]
    _assert_response_envelope(
        response,
        request_id=request_id,
        plane=plane,
        limit=limit,
    )

    doc = response.document
    if response.http_status == 200:
        assert [item["id"] for item in doc["results"]] == expected["ids"]
        assert doc["ambiguous"] is expected["ambiguous"]
        assert doc["total"] == expected["total"]
        if "truncated" in expected:
            assert doc["truncated"] is expected["truncated"]
        if "top_candidates" in expected:
            assert doc["top_candidates"] == expected["top_candidates"]
        if "types_searched" in expected:
            assert doc["types_searched"] == expected["types_searched"]
    else:
        assert doc["code"] == expected["code"]
        if "reason" in expected:
            assert doc["details"]["reason"] == expected["reason"]


@pytest.mark.parametrize("case", PARENT_CASES, ids=[f"PARENT-{c['name']}" for c in PARENT_CASES])
def test_parent_t01_cases_against_parent_search_module(case: dict[str, Any]) -> None:
    response, request_id = _execute_search_case(
        case,
        fixture_data=PARENT_FIXTURE_DATA,
        request_prefix="synthetic-e13-wp12-parent",
    )
    expected = case["expected"]
    req = case["request"]
    plane = sq.Plane(req["plane"])
    limit = req.get("limit", sq.DEFAULT_LIMIT)

    assert response.http_status == expected["status"], case["name"]
    _assert_response_envelope(
        response,
        request_id=request_id,
        plane=plane,
        limit=limit,
    )
    assert _summarize_outcome(response) == expected, case["name"]


# --- 3. Sibling ST01 negative controls (NC-SRCH-001..006) -------------------


def test_st01_negative_control_cross_tenant_isolation() -> None:
    ctrl = ST01_CONTROLS_BY_ID["NC-SRCH-001-CROSS-TENANT-COUNT-AND-LABEL-ISOLATION"]
    baseline_case = ST01_CASES_BY_ID[ctrl["baseline_case_id"]]
    isolated_case = ST01_CASES_BY_ID[ctrl["isolated_case_id"]]

    tenant_a = baseline_case["request"]["tenant_id"]
    only_tenant_a = copy.deepcopy(ST01_CASES_DATA)
    only_tenant_a["inventory_records"] = [
        rec for rec in only_tenant_a["inventory_records"] if rec["tenant_id"] == tenant_a
    ]
    full_resp, _ = _execute_search_case(baseline_case, fixture_data=ST01_CASES_DATA)
    isolated_index = sq.index_from_fixture(only_tenant_a)
    scoped_resp, _ = _execute_search_case(
        baseline_case,
        index=isolated_index,
        fixture_data=only_tenant_a,
    )
    assert full_resp.document == scoped_resp.document

    resp, _ = _execute_search_case(isolated_case, fixture_data=ST01_CASES_DATA)
    assert resp.http_status == ctrl["expected"]["http_status"]
    assert resp.document["total"] == ctrl["expected"]["total"]
    assert resp.document["ambiguous"] is ctrl["expected"]["ambiguous"]
    serialized = json.dumps(resp.document)
    for forbidden in ctrl["expected"]["forbidden_substrings"]:
        assert forbidden not in serialized

    tenant_of = {rec["id"]: rec["tenant_id"] for rec in ST01_CASES_DATA["inventory_records"]}
    for case in ST01_CASES:
        if case["request"]["plane"] != "private_user_device":
            continue
        case_resp, _ = _execute_search_case(case, fixture_data=ST01_CASES_DATA)
        if case_resp.http_status == 200:
            assert all(
                tenant_of[item["id"]] == case["request"]["tenant_id"]
                for item in case_resp.document["results"]
            )


def test_st01_negative_control_plane_and_unit_field_load_rejection() -> None:
    ctrl = ST01_CONTROLS_BY_ID["NC-SRCH-002-PLANE-AND-UNIT-FIELD-LOAD-REJECTION"]

    with pytest.raises(api_errors.ContractValidationError) as ctx_exc:
        request_context.RequestContext(
            request_id=SYNTHETIC_REQUEST_ID,
            plane=sq.Plane.SHARED_CATALOG,
            tenant_id=SYNTHETIC_TENANT_A,
        )
    assert ctx_exc.value.code == "UAD_AUTH_TENANT_MISMATCH"

    assert set(ctrl["unit_fields"]) == sq.UNIT_FIELDS
    for unit_field in ctrl["unit_fields"]:
        bad_nested = copy.deepcopy(ST01_CASES_DATA["catalog_records"])
        bad_nested[0]["fields"][unit_field] = f"synthetic-{unit_field}"
        with pytest.raises(ValueError):
            sq.SearchIndex(bad_nested, ST01_CASES_DATA["inventory_records"])

        bad_top = copy.deepcopy(ST01_CASES_DATA["catalog_records"])
        bad_top[0][unit_field] = f"synthetic-{unit_field}"
        with pytest.raises(ValueError):
            sq.SearchIndex(bad_top, ST01_CASES_DATA["inventory_records"])

    for missing_tenant in (None, ""):
        bad_inv = copy.deepcopy(ST01_CASES_DATA["inventory_records"])
        bad_inv[0]["tenant_id"] = missing_tenant
        with pytest.raises(ValueError):
            sq.SearchIndex(ST01_CASES_DATA["catalog_records"], bad_inv)

    wrong_cat_type = copy.deepcopy(ST01_CASES_DATA["catalog_records"])
    wrong_cat_type[0]["type"] = ctrl["invalid_catalog_type"]
    with pytest.raises(ValueError):
        sq.SearchIndex(wrong_cat_type, ST01_CASES_DATA["inventory_records"])

    wrong_inv_type = copy.deepcopy(ST01_CASES_DATA["inventory_records"])
    wrong_inv_type[0]["type"] = ctrl["invalid_inventory_type"]
    with pytest.raises(ValueError):
        sq.SearchIndex(ST01_CASES_DATA["catalog_records"], wrong_inv_type)

    bad_cat_field = copy.deepcopy(ST01_CASES_DATA["catalog_records"])
    bad_cat_field[0]["fields"][ctrl["unsearchable_catalog_field"]] = "synthetic-value"
    with pytest.raises(ValueError):
        sq.SearchIndex(bad_cat_field, ST01_CASES_DATA["inventory_records"])

    bad_inv_field = copy.deepcopy(ST01_CASES_DATA["inventory_records"])
    bad_inv_field[0]["fields"][ctrl["unsearchable_inventory_field"]] = "synthetic-value"
    with pytest.raises(ValueError):
        sq.SearchIndex(ST01_CASES_DATA["catalog_records"], bad_inv_field)


def test_st01_negative_control_collector_per_type_authorization() -> None:
    ctrl = ST01_CONTROLS_BY_ID["NC-SRCH-003-COLLECTOR-PER-TYPE-AUTHORIZATION"]
    collector_resp, _ = _execute_search_case(
        ST01_CASES_BY_ID[ctrl["collector_case_id"]],
        fixture_data=ST01_CASES_DATA,
    )
    assert collector_resp.http_status == 200
    assert collector_resp.document["types_searched"] == ctrl["expected"]["allowed_types"]
    assert all(
        item["type"] != ctrl["expected"]["forbidden_type"]
        for item in collector_resp.document["results"]
    )

    denied_resp, _ = _execute_search_case(
        ST01_CASES_BY_ID[ctrl["forbidden_type_case_id"]],
        fixture_data=ST01_CASES_DATA,
    )
    assert denied_resp.http_status == ctrl["expected"]["denied_status"]
    assert denied_resp.document["code"] == ctrl["expected"]["denied_code"]
    api_errors.validate_problem_document(denied_resp.document)

    for plane, types in sq.TYPES.items():
        for result_type in types:
            route = sq.TYPE_ROUTE[result_type].format(tenant_id=SYNTHETIC_TENANT_A)
            assert boundaries.plane_for(route) is plane


def test_st01_negative_control_no_query_echo_and_projection_allowlist() -> None:
    ctrl = ST01_CONTROLS_BY_ID["NC-SRCH-004-NO-QUERY-ECHO-AND-PROJECTION-ALLOWLIST"]
    allowed = set(ctrl["allowed_result_keys"])
    forbidden = set(ctrl["forbidden_result_keys"])

    for case in ST01_CASES:
        resp, _ = _execute_search_case(case, fixture_data=ST01_CASES_DATA)
        if resp.http_status == 200:
            assert resp.headers["Content-Type"] == ctrl["expected"]["json_media_type"]
            for item in resp.document["results"]:
                assert set(item) == allowed
                assert not (forbidden & set(item))
        else:
            assert resp.headers["Content-Type"] == ctrl["expected"]["problem_media_type"]
            api_errors.validate_problem_document(resp.document)

    refusal_resp, _ = _execute_search_case(
        ST01_CASES_BY_ID[ctrl["refusal_case_id"]],
        fixture_data=ST01_CASES_DATA,
    )
    serialized = json.dumps(refusal_resp.document)
    for token in ctrl["forbidden_echo_tokens"]:
        assert token not in serialized


def test_st01_negative_control_nfkc_and_raw_cap_bounds(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    ctrl = ST01_CONTROLS_BY_ID["NC-SRCH-005-NFKC-AND-RAW-CAP-BOUNDS"]
    with pytest.raises(sq.QueryRejected) as nfkc_exc:
        sq.parse_query(
            "x" * (sq.MAX_QUERY_LENGTH - 1) + ctrl["ligature_char"],
            sq.Plane.SHARED_CATALOG,
        )
    assert nfkc_exc.value.reason == ctrl["expected"]["reason"]

    real_normalize = sq.unicodedata.normalize

    def guarded(form: str, text: str) -> str:
        assert len(text) <= sq.RAW_LENGTH_CAP, "normalized an oversized raw query"
        return real_normalize(form, text)

    monkeypatch.setattr(sq.unicodedata, "normalize", guarded)
    with pytest.raises(sq.QueryRejected) as raw_exc:
        sq.parse_query("q" * ctrl["oversized_raw_length"], sq.Plane.SHARED_CATALOG)
    assert raw_exc.value.reason == ctrl["expected"]["reason"]


def test_st01_negative_control_reference_module_mutations() -> None:
    ctrl = ST01_CONTROLS_BY_ID["NC-SRCH-006-REFERENCE-MODULE-MUTATIONS"]
    source = API_MODULE_PATH.read_text(encoding="utf-8")

    for mutation in ctrl["mutations"]:
        assert source.count(mutation["old"]) == 1, mutation["name"]
        mutant = load_search_module(
            source.replace(mutation["old"], mutation["new"]),
            name=f"search_query_996_mutant_{mutation['name'].replace('-', '_')}",
        )
        case = ST01_CASES_BY_ID[mutation["case_id"]]
        response, _ = _execute_search_case(
            case,
            module=mutant,
            fixture_data=ST01_CASES_DATA,
        )
        expected_summary = {
            key: val
            for key, val in case["expected"].items()
            if key in {"status", "ids", "ambiguous", "total", "code", "reason"}
        }
        assert _summarize_outcome(response) != expected_summary, mutation["name"]


# --- 4. Package-specific invariant verification -----------------------------


def test_invariant_part1_typed_results_from_only_requested_plane() -> None:
    """Invariant part 1: Return typed results from only requested plane."""
    index = sq.index_from_fixture(ST01_CASES_DATA)

    # Disjoint type sets across planes and strict route-plane alignment.
    catalog_types = set(sq.TYPES[sq.Plane.SHARED_CATALOG])
    inventory_types = set(sq.TYPES[sq.Plane.PRIVATE_USER_DEVICE])
    assert catalog_types.isdisjoint(inventory_types)
    assert set(sq.TYPE_ROUTE) == (catalog_types | inventory_types)
    for plane, types in sq.TYPES.items():
        assert sq.QUALIFIERS[plane] == sq.FIELDS[plane] + ("type",)
        for result_type in types:
            route = sq.TYPE_ROUTE[result_type].format(tenant_id=SYNTHETIC_TENANT_A)
            assert boundaries.plane_for(route) is plane

    # Shared terms queried with dual scopes never cross planes.
    catalog_ctx = request_context.RequestContext(
        request_id="synthetic-plane-isolation-cat",
        plane=sq.Plane.SHARED_CATALOG,
        tenant_id=None,
    )
    inv_a_ctx = request_context.RequestContext(
        request_id="synthetic-plane-isolation-inv-a",
        plane=sq.Plane.PRIVATE_USER_DEVICE,
        tenant_id=SYNTHETIC_TENANT_A,
    )

    for shared_term in ("aurora 14 laptop", "nimbus", "orbit"):
        cat_resp = sq.search(
            index,
            context=catalog_ctx,
            principal_kind=boundaries.PrincipalKind.INTERACTIVE_USER,
            scopes={"catalog:read", "tenant:read"},
            principal_tenant_id=None,
            query=shared_term,
        )
        inv_resp = sq.search(
            index,
            context=inv_a_ctx,
            principal_kind=boundaries.PrincipalKind.INTERACTIVE_USER,
            scopes={"catalog:read", "tenant:read"},
            principal_tenant_id=SYNTHETIC_TENANT_A,
            query=shared_term,
        )
        assert cat_resp.http_status == 200
        assert inv_resp.http_status == 200
        cat_ids = {r["id"] for r in cat_resp.document["results"]}
        inv_ids = {r["id"] for r in inv_resp.document["results"]}
        assert cat_ids.isdisjoint(inv_ids)
        assert all(r["plane"] == "shared_catalog" for r in cat_resp.document["results"])
        assert all(r["type"] in catalog_types for r in cat_resp.document["results"])
        assert all(r["plane"] == "private_user_device" for r in inv_resp.document["results"])
        assert all(r["type"] in inventory_types for r in inv_resp.document["results"])

    # Orbit exists in Tenant B inventory and shared catalog, never Tenant A inventory.
    inv_a_orbit = sq.search(
        index,
        context=inv_a_ctx,
        principal_kind=boundaries.PrincipalKind.INTERACTIVE_USER,
        scopes={"tenant:read"},
        principal_tenant_id=SYNTHETIC_TENANT_A,
        query="orbit",
    )
    assert inv_a_orbit.http_status == 200
    assert inv_a_orbit.document["total"] == 0
    assert inv_a_orbit.document["results"] == []

    # Private plane requires tenant UUID; shared plane forbids tenant_id.
    with pytest.raises(api_errors.ContractValidationError) as missing_tenant:
        request_context.RequestContext(
            request_id="synthetic-missing-tenant",
            plane=sq.Plane.PRIVATE_USER_DEVICE,
            tenant_id=None,
        )
    assert missing_tenant.value.code == "UAD_REQ_INVALID_FORMAT"

    with pytest.raises(api_errors.ContractValidationError) as bad_uuid:
        request_context.RequestContext(
            request_id="synthetic-bad-tenant-uuid",
            plane=sq.Plane.PRIVATE_USER_DEVICE,
            tenant_id="not-a-uuid",
        )
    assert bad_uuid.value.code == "UAD_REQ_INVALID_FORMAT"

    # Cross-plane principal tenant on shared_catalog does not leak inventory.
    cat_with_principal_tenant = sq.search(
        index,
        context=catalog_ctx,
        principal_kind=boundaries.PrincipalKind.INTERACTIVE_USER,
        scopes={"catalog:read", "tenant:read"},
        principal_tenant_id=SYNTHETIC_TENANT_A,
        query="render-node",
    )
    assert cat_with_principal_tenant.http_status == 200
    assert cat_with_principal_tenant.document["total"] == 0

    # Ranking invariant: exact (3) > prefix (2) > contains (1), then (-score, type, id).
    ranking_resp = sq.search(
        index,
        context=catalog_ctx,
        principal_kind=boundaries.PrincipalKind.INTERACTIVE_USER,
        scopes={"catalog:read"},
        principal_tenant_id=None,
        query="nimbus",
    )
    assert ranking_resp.http_status == 200
    scores = [item["score"] for item in ranking_resp.document["results"]]
    assert scores == sorted(scores, reverse=True)
    # 3 exact matches across hardware_product, software_package, software_product
    assert ranking_resp.document["ambiguous"] is True
    assert ranking_resp.document["top_candidates"] == [
        "uad-hw-prod:nimbus-gpu",
        "pkg:npm/nimbus@1.0.0",
        "uad-sw-prod:nimbus",
    ]
    assert [item["match"] for item in ranking_resp.document["results"]] == [
        "exact",
        "exact",
        "exact",
    ]


def test_invariant_part2_bound_query_length_terms_and_limit(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Invariant part 2: Bound query length (raw + NFKC), term count, term length, and limit."""
    index = sq.index_from_fixture(ST01_CASES_DATA)
    ctx = request_context.RequestContext(
        request_id="synthetic-bounds-check",
        plane=sq.Plane.SHARED_CATALOG,
        tenant_id=None,
    )

    # Exact NFKC length boundary: 200 allowed, 201 rejected, 199 + ligature (expands to 202) rejected.
    parsed_200 = sq.parse_query("x" * sq.MAX_QUERY_LENGTH, sq.Plane.SHARED_CATALOG)
    assert len(parsed_200) == 1 and len(parsed_200[0].text) == sq.MAX_QUERY_LENGTH

    with pytest.raises(sq.QueryRejected) as exc_201:
        sq.parse_query("x" * (sq.MAX_QUERY_LENGTH + 1), sq.Plane.SHARED_CATALOG)
    assert exc_201.value.reason == "query_too_long"

    with pytest.raises(sq.QueryRejected) as exc_ligature:
        sq.parse_query("x" * (sq.MAX_QUERY_LENGTH - 1) + "ﬃ", sq.Plane.SHARED_CATALOG)
    assert exc_ligature.value.reason == "query_too_long"

    # Raw cap (800): 800 spaces/chars hits NFKC length check, 801 fails BEFORE unicodedata.normalize.
    real_normalize = sq.unicodedata.normalize
    normalize_calls: list[int] = []

    def tracking_normalize(form: str, text: str) -> str:
        normalize_calls.append(len(text))
        return real_normalize(form, text)

    monkeypatch.setattr(sq.unicodedata, "normalize", tracking_normalize)

    with pytest.raises(sq.QueryRejected) as exc_800:
        sq.parse_query("q" * sq.RAW_LENGTH_CAP, sq.Plane.SHARED_CATALOG)
    assert exc_800.value.reason == "query_too_long"
    assert normalize_calls == [sq.RAW_LENGTH_CAP]

    normalize_calls.clear()
    with pytest.raises(sq.QueryRejected) as exc_801:
        sq.parse_query("q" * (sq.RAW_LENGTH_CAP + 1), sq.Plane.SHARED_CATALOG)
    assert exc_801.value.reason == "query_too_long"
    assert normalize_calls == []

    # Term count and minimum normalized term length boundaries.
    eight_terms = sq.parse_query("aa bb cc dd ee ff gg hh", sq.Plane.SHARED_CATALOG)
    assert len(eight_terms) == sq.MAX_TERMS

    with pytest.raises(sq.QueryRejected) as exc_nine:
        sq.parse_query("aa bb cc dd ee ff gg hh ii", sq.Plane.SHARED_CATALOG)
    assert exc_nine.value.reason == "too_many_terms"

    assert sq.parse_query("ab", sq.Plane.SHARED_CATALOG)[0].text == "ab"
    for short_query in ("a", "a!", '"a"', '"  "', "nimbus a"):
        with pytest.raises(sq.QueryRejected) as exc_short:
            sq.parse_query(short_query, sq.Plane.SHARED_CATALOG)
        assert exc_short.value.reason == "term_too_short", short_query

    for blank_query in ("", "   ", "\t", None, 123):
        with pytest.raises(sq.QueryRejected) as exc_blank:
            sq.parse_query(blank_query, sq.Plane.SHARED_CATALOG)
        assert exc_blank.value.reason == "empty_query", blank_query

    # Limit bounds: 1 and MAX_LIMIT (50) succeed; 0, -1, 51, bool, str, None fail.
    for valid_limit in (1, sq.MAX_LIMIT):
        resp = sq.search(
            index,
            context=ctx,
            principal_kind=boundaries.PrincipalKind.INTERACTIVE_USER,
            scopes={"catalog:read"},
            principal_tenant_id=None,
            query="nimbus",
            limit=valid_limit,
        )
        assert resp.http_status == 200
        assert resp.document["limit"] == valid_limit

    for invalid_limit in (0, -1, sq.MAX_LIMIT + 1, True, False, "20", None):
        resp = sq.search(
            index,
            context=ctx,
            principal_kind=boundaries.PrincipalKind.INTERACTIVE_USER,
            scopes={"catalog:read"},
            principal_tenant_id=None,
            query="nimbus",
            limit=invalid_limit,
        )
        assert resp.http_status == 400, invalid_limit
        assert resp.document["code"] == "UAD_REQ_INVALID_FORMAT"
        assert resp.document["details"] == {"reason": "invalid_limit"}
        api_errors.validate_problem_document(resp.document)

    # #1024 normalization parity: NFKC, ASCII-only lowercasing, non-ASCII kept verbatim.
    assert sq.normalize("  Aurora-14_LAPTOP!! ") == "aurora 14 laptop"
    assert sq.normalize("ＡＵＲＯＲＡ") == "aurora"
    assert sq.normalize("CAFÉ") == "cafÉ"
    assert sq.normalize("café") == "café"


@pytest.mark.parametrize(
    ("raw_query", "plane", "expected_reason"),
    [
        ("AND nimbus", sq.Plane.SHARED_CATALOG, "boolean_operator"),
        ("nimbus OR gpu", sq.Plane.SHARED_CATALOG, "boolean_operator"),
        ("NOT nimbus", sq.Plane.SHARED_CATALOG, "boolean_operator"),
        ("nimbus && gpu", sq.Plane.SHARED_CATALOG, "boolean_operator"),
        ("nimbus || gpu", sq.Plane.SHARED_CATALOG, "boolean_operator"),
        ("nimb*", sq.Plane.SHARED_CATALOG, "unsupported_wildcard"),
        ("nimb?", sq.Plane.SHARED_CATALOG, "unsupported_wildcard"),
        ("/nimbus/", sq.Plane.SHARED_CATALOG, "unsupported_regex"),
        ("(nimbus)", sq.Plane.SHARED_CATALOG, "unsupported_grouping"),
        ("[nimbus]", sq.Plane.SHARED_CATALOG, "unsupported_grouping"),
        ("{nimbus}", sq.Plane.SHARED_CATALOG, "unsupported_grouping"),
        ("nimbus~2", sq.Plane.SHARED_CATALOG, "unsupported_fuzzy"),
        ("nimbus^3", sq.Plane.SHARED_CATALOG, "unsupported_boost"),
        ("nimbus\\gpu", sq.Plane.SHARED_CATALOG, "unsupported_escape"),
        ("+nimbus", sq.Plane.SHARED_CATALOG, "unsupported_prefix_operator"),
        ("-nimbus", sq.Plane.SHARED_CATALOG, "unsupported_prefix_operator"),
        ("nimbus +gpu", sq.Plane.SHARED_CATALOG, "unsupported_prefix_operator"),
        ("nimbus -gpu", sq.Plane.SHARED_CATALOG, "unsupported_prefix_operator"),
        ('"unclosed', sq.Plane.SHARED_CATALOG, "unbalanced_quote"),
        ('aa "bb "cc"', sq.Plane.SHARED_CATALOG, "unbalanced_quote"),
        ("nimbus\x00gpu", sq.Plane.SHARED_CATALOG, "control_character"),
        ("nimbus\x7fgpu", sq.Plane.SHARED_CATALOG, "control_character"),
        ("nimbus\u200bgpu", sq.Plane.SHARED_CATALOG, "control_character"),
        ('nimbus"gpu"', sq.Plane.SHARED_CATALOG, "malformed_item"),
        ("owner:synthetic", sq.Plane.SHARED_CATALOG, "unknown_qualifier"),
        ("label:render-node", sq.Plane.SHARED_CATALOG, "unknown_qualifier"),
        ("software:nimbus", sq.Plane.SHARED_CATALOG, "unknown_qualifier"),
        ("vendor:example", sq.Plane.PRIVATE_USER_DEVICE, "unknown_qualifier"),
        ("alias:aur", sq.Plane.PRIVATE_USER_DEVICE, "unknown_qualifier"),
        ("identifier:pci", sq.Plane.PRIVATE_USER_DEVICE, "unknown_qualifier"),
        ("type:device", sq.Plane.SHARED_CATALOG, "type_not_on_plane"),
        ("type:installation", sq.Plane.SHARED_CATALOG, "type_not_on_plane"),
        ("type:hardware_product", sq.Plane.PRIVATE_USER_DEVICE, "type_not_on_plane"),
        ("type:software_package", sq.Plane.PRIVATE_USER_DEVICE, "type_not_on_plane"),
    ],
)
def test_invariant_part3_reject_unsupported_syntax_matrix(
    raw_query: str,
    plane: sq.Plane,
    expected_reason: str,
) -> None:
    """Invariant part 3: Reject unsupported syntax with 400 UAD_REQ_INVALID_FORMAT."""
    index = sq.index_from_fixture(ST01_CASES_DATA)
    ctx = request_context.RequestContext(
        request_id="synthetic-syntax-refusal",
        plane=plane,
        tenant_id=SYNTHETIC_TENANT_A if plane is sq.Plane.PRIVATE_USER_DEVICE else None,
    )
    resp = sq.search(
        index,
        context=ctx,
        principal_kind=boundaries.PrincipalKind.INTERACTIVE_USER,
        scopes={"catalog:read", "tenant:read"},
        principal_tenant_id=SYNTHETIC_TENANT_A if plane is sq.Plane.PRIVATE_USER_DEVICE else None,
        query=raw_query,
    )
    assert resp.http_status == 400
    assert resp.document["code"] == "UAD_REQ_INVALID_FORMAT"
    assert resp.document["details"] == {"reason": expected_reason}
    api_errors.validate_problem_document(resp.document)
    assert raw_query not in json.dumps(resp.document)


def test_invariant_part3_quoted_phrases_and_allowed_qualifiers() -> None:
    """Quoted phrases treat operator tokens as literal text; allowed qualifiers work per plane."""
    index = sq.index_from_fixture(ST01_CASES_DATA)
    cat_ctx = request_context.RequestContext(
        request_id="synthetic-phrase-and-qualifiers-cat",
        plane=sq.Plane.SHARED_CATALOG,
        tenant_id=None,
    )
    inv_ctx = request_context.RequestContext(
        request_id="synthetic-phrase-and-qualifiers-inv",
        plane=sq.Plane.PRIVATE_USER_DEVICE,
        tenant_id=SYNTHETIC_TENANT_A,
    )

    # Lowercase boolean words and quoted operator tokens are literal text, not operators.
    quoted_ops = sq.parse_query('"nimbus AND gpu" "nimb*"', sq.Plane.SHARED_CATALOG)
    assert quoted_ops == (
        sq.Term(None, "nimbus and gpu"),
        sq.Term(None, "nimb"),
    )

    # Every catalog qualifier works on shared_catalog.
    for query_text, expected_id in (
        ('name:"Aurora 14 Laptop"', "uad-hw-prod:aurora-14"),
        ('vendor:"Example Synthetic Manufacturer"', "uad-hw-prod:aurora-14"),
        ("alias:aur-14", "uad-hw-prod:aurora-14"),
        ('identifier:"pci ffff:0a14"', "uad-hw-prod:aurora-14"),
        ("type:hardware_vendor", "uad-hw-ven:example-mfg"),
        ('type:"hardware product" nimbus', "uad-hw-prod:nimbus-gpu"),
    ):
        resp = sq.search(
            index,
            context=cat_ctx,
            principal_kind=boundaries.PrincipalKind.INTERACTIVE_USER,
            scopes={"catalog:read"},
            principal_tenant_id=None,
            query=query_text,
        )
        assert resp.http_status == 200, query_text
        assert expected_id in [r["id"] for r in resp.document["results"]], query_text

    # Every inventory qualifier works on private_user_device.
    for query_text, expected_id in (
        ("name:workstation", "d1a00002-1111-4111-8111-111111111111"),
        ("label:render-node type:device", "d1a00002-1111-4111-8111-111111111111"),
        ("software:nimbus type:installation", "e1a00001-1111-4111-8111-111111111111"),
    ):
        resp = sq.search(
            index,
            context=inv_ctx,
            principal_kind=boundaries.PrincipalKind.INTERACTIVE_USER,
            scopes={"tenant:read"},
            principal_tenant_id=SYNTHETIC_TENANT_A,
            query=query_text,
        )
        assert resp.http_status == 200, query_text
        assert [r["id"] for r in resp.document["results"]] == [expected_id], query_text


# --- 5. Scoped verification report & explicit unexercised capabilities ------


def test_scoped_verification_report_and_unexercised_capabilities() -> None:
    report = build_contract_verification_report()
    assert report["work_item"] == WORK_ITEM_ID
    assert report["issue"] == ISSUE_NUMBER
    assert report["parent_work_item"] == PARENT_WORK_ITEM_ID
    assert report["parent_issue"] == PARENT_ISSUE_NUMBER
    assert report["sibling_work_item"] == SIBLING_WORK_ITEM_ID
    assert report["sibling_fixture_issue"] == SIBLING_ISSUE_NUMBER
    assert report["contract"] == "uad.e13.search.query"
    assert report["contract_version"] == sq.CONTRACT_VERSION
    assert report["invariant"] == PACKAGE_INVARIANT
    assert report["planes"] == ["private_user_device", "shared_catalog"]
    assert report["offline_only"] is True
    assert report["live_network_used"] is False
    assert report["live_database_used"] is False
    assert report["exercised"] == {
        "st01_cases": 53,
        "st01_negative_controls": 6,
        "parent_cases": 50,
        "mutation_controls": 9,
    }

    unexercised = report["unexercised_capabilities"]
    assert len(unexercised) == 6
    seen_ids: set[str] = set()
    for item in unexercised:
        assert item["capability_id"] not in seen_ids
        seen_ids.add(item["capability_id"])
        assert item["area"]
        assert item["detail"]
        assert item["evidence_ref"] == "docs/architecture/contracts/e13-12-search-query.md"
        section_text = _extract_section(CONTRACT_DOC, item["contract_section"]).lower()
        assert item["contract_keyword"] in section_text
