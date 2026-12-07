"""Offline stdlib-only contract verification suite for UAD-E13-WP14-T01-ST02 (#1000).

Executes all contract checks for ``docs/architecture/contracts/e13-14-query-pagination.md``
against the sibling ST01 synthetic fixtures (``tests/fixtures/uad/e13/query/pagination/``,
#999) and the parent T01 implementation (``services/api/query/pagination/``, #973), plus
the E13 pagination cursor contract (``services/api/architecture/contracts/pagination.py``).

Package-specific invariant:
    Deterministic tie-break on ID and reject stale/tampered or cross-tenant
    tokens without row leaks.

Python 3.12+ standard library only (plus pytest), 100% offline, synthetic data only.
Records explicit unexercised capabilities without mutating parent code or fixtures.
"""

from __future__ import annotations

import ast
import base64
import copy
import hashlib
import hmac
import importlib.util
import json
from pathlib import Path
import random
import re
import socket
import subprocess
import sys
from typing import Any
import unittest.mock
import urllib.request

import pytest

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from services.api.architecture.contracts import api_errors, pagination  # noqa: E402

PAGINATION_PKG_DIR = ROOT / "services" / "api" / "query" / "pagination"
QUERY_PAGINATION_PATH = PAGINATION_PKG_DIR / "query_pagination.py"
PARENT_FIXTURE_PATH = PAGINATION_PKG_DIR / "query-pagination-fixtures.json"
PARENT_TESTS_PATH = PAGINATION_PKG_DIR / "test_api_query_pagination.py"

ST01_FIXTURE_DIR = ROOT / "tests" / "fixtures" / "uad" / "e13" / "query" / "pagination"
ST01_CASES_PATH = ST01_FIXTURE_DIR / "cases.json"
ST01_CONTROLS_PATH = ST01_FIXTURE_DIR / "negative-controls.json"
ST01_README_PATH = ST01_FIXTURE_DIR / "README.md"
ST01_TESTS_PATH = ROOT / "tests" / "contracts" / "test_e13_wp14_st01_pagination.py"

CONTRACT_DOC_PATH = ROOT / "docs" / "architecture" / "contracts" / "e13-14-query-pagination.md"
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"

INVARIANT_STATEMENT = (
    "Deterministic tie-break on ID and reject stale/tampered or cross-tenant "
    "tokens without row leaks."
)

PRIMARY_SECRET = b"synthetic-query-pagination-test-key-32b"
WRONG_SECRET = b"wrong-synthetic-query-pagination-key-32"
SECRET_MAP: dict[str, bytes] = {
    "primary_synthetic_test_key": PRIMARY_SECRET,
    "wrong_synthetic_test_key": WRONG_SECRET,
}

REQUIRED_CATEGORIES: frozenset[str] = frozenset(
    {
        "concurrent_append",
        "duplicate_sort_key",
        "invalid_cursor",
        "tenant_switch",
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

UNEXERCISED_CAPABILITIES: tuple[dict[str, Any], ...] = (
    {
        "id": "postgresql-keyset-sql-execution",
        "capability": (
            "PostgreSQL user_data, hardware_catalog, and software_catalog keyset SQL queries, "
            "indexes, and transactional snapshot isolation"
        ),
        "boundary": "E13-14 / three-collections PostgreSQL boundary",
        "verified_offline": False,
        "reason": (
            "Parent query_pagination.paginate operates on in-memory Python row lists; "
            "live PostgreSQL connections, SQL plans, and MVCC snapshot concurrency are deferred."
        ),
    },
    {
        "id": "live-http-transport-and-problem-json-serialization",
        "capability": (
            "Live HTTP/ASGI request routing, bearer/mTLS authentication middleware, "
            "and HTTP 400 application/problem+json serialization"
        ),
        "boundary": "E13-14 Section 3 / E13-01 RFC 9457 transport layer",
        "verified_offline": False,
        "reason": (
            "paginate() is an in-process function raising ContractValidationError/ValueError "
            "without opening sockets or running an HTTP server."
        ),
    },
    {
        "id": "backward-prev-cursor-traversal",
        "capability": "Backward cursor traversal (direction='prev') in query_pagination.paginate",
        "boundary": "pagination.CURSOR_DIRECTIONS vs query_pagination.paginate",
        "verified_offline": False,
        "reason": (
            "pagination.py allows direction in {'next', 'prev'}, whereas query_pagination.paginate "
            "only emits and advances forward ('next') cursors."
        ),
    },
    {
        "id": "descending-sort-and-null-collation",
        "capability": "Descending sort direction and SQL NULLS FIRST / NULLS LAST collation",
        "boundary": "query_pagination._sort_key ascending tuple comparison",
        "verified_offline": False,
        "reason": (
            "query_pagination.paginate sorts ascending via Python tuple (sort_key, id) "
            "for comparable non-null sort keys; descending and mixed-null collation are deferred."
        ),
    },
    {
        "id": "row-level-filter-predicate-evaluation",
        "capability": "Applying query filter predicates to filter stored rows before slicing",
        "boundary": "query_pagination._canonical vs E13-13 query filters",
        "verified_offline": False,
        "reason": (
            "query_pagination.paginate binds canonical filters into the signed cursor resource "
            "to reject filter switches; predicate evaluation against rows is owned by E13-13/SQL."
        ),
    },
    {
        "id": "production-hmac-key-rotation-and-clock-telemetry",
        "capability": "Production HMAC cursor key rotation and multi-node clock-skew telemetry",
        "boundary": "pagination.encode_cursor / decode_cursor secret & now parameters",
        "verified_offline": False,
        "reason": (
            "Offline verification exercises static >=32-byte synthetic secrets and explicit "
            "integer timestamps rather than KMS/key-rotation infrastructure."
        ),
    },
)


def _load_query_pagination() -> Any:
    """Load flat query_pagination.py via spec_from_file_location with sys.modules registered first."""
    name = "query_pagination"
    if name in sys.modules:
        mod = sys.modules[name]
        assert mod.__file__ is not None
        assert Path(mod.__file__).resolve() == QUERY_PAGINATION_PATH.resolve()
        return mod
    spec = importlib.util.spec_from_file_location(name, QUERY_PAGINATION_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


qp = _load_query_pagination()

ST01_CASES_DATA: dict[str, Any] = json.loads(ST01_CASES_PATH.read_text(encoding="utf-8"))
ST01_CONTROLS_DATA: dict[str, Any] = json.loads(ST01_CONTROLS_PATH.read_text(encoding="utf-8"))
ST01_CASES: list[dict[str, Any]] = ST01_CASES_DATA["cases"]
ST01_CONTROLS: list[dict[str, Any]] = ST01_CONTROLS_DATA["controls"]
NOW: int = ST01_CASES_DATA["now"]

PARENT_FIXTURE_DATA: dict[str, Any] = json.loads(PARENT_FIXTURE_PATH.read_text(encoding="utf-8"))
CONTRACT_DOC: str = CONTRACT_DOC_PATH.read_text(encoding="utf-8")
THREE_COLLECTIONS_DOC: str = THREE_COLLECTIONS_PATH.read_text(encoding="utf-8")
PARENT_TESTS_SRC: str = PARENT_TESTS_PATH.read_text(encoding="utf-8")


@pytest.fixture(autouse=True)
def _forbid_live_network_and_subprocess() -> Any:
    """Guarantee every contract check executes 100% offline with zero I/O or subprocesses."""
    with (
        unittest.mock.patch.object(
            socket, "socket", side_effect=AssertionError("offline contract suite: no sockets")
        ),
        unittest.mock.patch.object(
            socket,
            "create_connection",
            side_effect=AssertionError("offline contract suite: no network"),
        ),
        unittest.mock.patch.object(
            urllib.request,
            "urlopen",
            side_effect=AssertionError("offline contract suite: no urlopen"),
        ),
        unittest.mock.patch.object(
            subprocess, "run", side_effect=AssertionError("offline contract suite: no subprocess")
        ),
        unittest.mock.patch.object(
            subprocess, "Popen", side_effect=AssertionError("offline contract suite: no subprocess")
        ),
    ):
        yield


def _dataset(name: str) -> list[dict[str, Any]]:
    return [copy.deepcopy(row) for row in ST01_CASES_DATA["datasets"][name]]


def _tenant(name: str) -> str:
    return ST01_CASES_DATA["tenants"][name]


def _all_known_row_ids() -> set[str]:
    ids = {row["id"] for rows in ST01_CASES_DATA["datasets"].values() for row in rows}
    ids.update(row["id"] for row in PARENT_FIXTURE_DATA["rows"])
    for case in ST01_CASES:
        for step in case.get("steps", []):
            ids.update(row["id"] for row in step.get("append_before_fetch", []))
    return ids


def _sign_raw_token(payload: dict[str, Any], secret: bytes) -> str:
    raw = json.dumps(
        payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True
    ).encode("utf-8")
    sig = hmac.new(secret, raw, hashlib.sha256).digest()
    enc_raw = base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")
    enc_sig = base64.urlsafe_b64encode(sig).rstrip(b"=").decode("ascii")
    return f"{enc_raw}.{enc_sig}"


def _issue_sample_cursor(
    *,
    tenant_name: str = "tenant_alpha",
    dataset_name: str = "concurrent_base",
    sort_field: str = "observed_at",
    filters: dict[str, Any] | None = None,
    limit: int = 2,
    now: int = NOW,
) -> tuple[str, list[dict[str, Any]], str, dict[str, Any]]:
    rows = _dataset(dataset_name)
    tenant_id = _tenant(tenant_name)
    effective_filters = copy.deepcopy(filters) if filters is not None else {"category": "hardware"}
    page1 = qp.paginate(
        rows,
        tenant_id=tenant_id,
        sort_field=sort_field,
        filters=effective_filters,
        limit=limit,
        now=now,
        secret=PRIMARY_SECRET,
    )
    assert page1["next_cursor"] is not None
    return page1["next_cursor"], rows, tenant_id, effective_filters


def _walk_all_pages(
    rows: list[dict[str, Any]],
    *,
    tenant_id: str,
    sort_field: str,
    filters: dict[str, Any],
    limit: int,
    now: int = NOW,
    secret: bytes = PRIMARY_SECRET,
) -> list[list[str]]:
    pages: list[list[str]] = []
    cursor: str | None = None
    seen_cursors: set[str] = set()
    while True:
        page = qp.paginate(
            rows,
            tenant_id=tenant_id,
            sort_field=sort_field,
            filters=filters,
            cursor=cursor,
            limit=limit,
            now=now,
            secret=secret,
        )
        assert set(page) == {"items", "next_cursor"}
        pages.append([item["id"] for item in page["items"]])
        cursor = page["next_cursor"]
        if cursor is None:
            break
        assert cursor not in seen_cursors
        seen_cursors.add(cursor)
    return pages


def _assert_no_row_or_secret_leak_in_text(text: str, label: str) -> None:
    for row_id in _all_known_row_ids():
        assert row_id not in text, f"{label}: leaked row id {row_id!r}"
    for tenant_id in ST01_CASES_DATA["tenants"].values():
        assert tenant_id not in text, f"{label}: leaked tenant id {tenant_id!r}"
    for secret in SECRET_MAP.values():
        assert secret.decode("ascii") not in text, f"{label}: leaked cursor secret"


def _assert_rejected_without_row_leak(
    fn: Any,
    expected: dict[str, Any],
    label: str,
) -> None:
    exc_name = expected["exception"]
    if exc_name == "ContractValidationError":
        with pytest.raises(api_errors.ContractValidationError) as exc_info:
            fn()
        err = exc_info.value
        assert err.code == expected["error_code"], label
        _assert_no_row_or_secret_leak_in_text(err.message, label)
        problem = api_errors.build_problem_document(
            request_id="req-synthetic-pagination-001",
            code=err.code,
            detail=err.message,
        )
        assert problem["status"] == 400
        assert problem["code"] == "UAD_REQ_INVALID_CURSOR"
        _assert_no_row_or_secret_leak_in_text(json.dumps(problem), f"{label}:problem")
    elif exc_name == "ValueError":
        with pytest.raises(ValueError) as exc_info:
            fn()
        _assert_no_row_or_secret_leak_in_text(str(exc_info.value), label)
    else:
        raise AssertionError(f"Unsupported exception name: {exc_name}")


def build_contract_verification_report() -> dict[str, Any]:
    """Build deterministic scoped verification report for UAD-E13-WP14-T01-ST02."""
    return {
        "work_item": "UAD-E13-WP14-T01-ST02",
        "issue": 1000,
        "parent_issue": 973,
        "sibling_fixture_issue": 999,
        "contract": "uad.e13.query.pagination",
        "contract_version": qp.CONTRACT_VERSION,
        "max_page_limit": qp.MAX_PAGE_LIMIT,
        "cursor_version": pagination.CURSOR_VERSION,
        "default_ttl_seconds": pagination.DEFAULT_CURSOR_TTL_SECONDS,
        "max_clock_skew_seconds": pagination.MAX_CLOCK_SKEW_SECONDS,
        "invariant": INVARIANT_STATEMENT,
        "exercised": {
            "st01_cases": len(ST01_CASES),
            "st01_negative_controls": len(ST01_CONTROLS),
            "parent_fixture_rows": len(PARENT_FIXTURE_DATA["rows"]),
            "categories": sorted({c["category"] for c in ST01_CASES}),
        },
        "offline_only": True,
        "synthetic_only": True,
        "live_network_used": False,
        "live_database_used": False,
        "unexercised_capabilities": [dict(item) for item in UNEXERCISED_CAPABILITIES],
    }


# --- 1. Layout, contract doc alignment, three-collections & stdlib purity ---


def test_st02_layout_doc_alignment_and_three_collections() -> None:
    for path in (
        PAGINATION_PKG_DIR,
        QUERY_PAGINATION_PATH,
        PARENT_FIXTURE_PATH,
        PARENT_TESTS_PATH,
        ST01_FIXTURE_DIR,
        ST01_CASES_PATH,
        ST01_CONTROLS_PATH,
        ST01_README_PATH,
        ST01_TESTS_PATH,
        CONTRACT_DOC_PATH,
        THREE_COLLECTIONS_PATH,
    ):
        assert path.exists(), f"Missing required artifact: {path}"

    # Flat module / namespace safety: no __init__.py in flat or test/fixture directories.
    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()
    assert not (ST01_FIXTURE_DIR / "__init__.py").exists()
    assert not (PAGINATION_PKG_DIR / "__init__.py").exists()

    assert "UAD-E13-WP14-T01" in CONTRACT_DOC
    assert "1.0.0" in CONTRACT_DOC
    assert "services/api/query/pagination/" in CONTRACT_DOC
    assert "Tie-break on ID" in CONTRACT_DOC
    assert "Concurrent append" in CONTRACT_DOC
    assert "Bound to sort + filters + tenant" in CONTRACT_DOC
    assert "ContractValidationError" in CONTRACT_DOC

    for schema_name in ("user_data", "hardware_catalog", "software_catalog"):
        assert schema_name in THREE_COLLECTIONS_DOC
    assert "tenant scope (``None`` on the shared catalog plane)" in (pagination.__doc__ or "")

    for fn_name in (
        "test_deterministic_tie_break_on_id",
        "test_concurrent_append_is_not_skipped_or_duplicated",
        "test_invalid_cursor_rejected_without_row_leak",
        "test_tenant_switch_rejected",
        "test_tampered_cursor_rejected",
        "test_stale_cursor_rejected",
    ):
        assert f"def {fn_name}" in PARENT_TESTS_SRC

    for doc in (ST01_CASES_DATA, ST01_CONTROLS_DATA):
        assert doc["schema_version"] == "1.0.0"
        assert doc["contract_version"] == qp.CONTRACT_VERSION
        assert doc["issue"] == 999
        assert doc["work_item"] == "UAD-E13-WP14-T01-ST01"
        assert doc["parent_work_item"] == "UAD-E13-WP14-T01"
        assert doc["synthetic"] is True
        assert doc["synthetic_only"] is True
        assert doc["contains_real_pii_or_serials"] is False
        assert "synthetic" in doc["description"].lower()

    bounds = ST01_CASES_DATA["bounds"]
    assert bounds["max_page_limit"] == qp.MAX_PAGE_LIMIT == 200
    assert bounds["default_ttl_seconds"] == pagination.DEFAULT_CURSOR_TTL_SECONDS == 300
    assert bounds["max_clock_skew_seconds"] == pagination.MAX_CLOCK_SKEW_SECONDS == 60
    assert bounds["cursor_version"] == pagination.CURSOR_VERSION == 1

    assert all(case.get("synthetic") is True for case in ST01_CASES)
    assert all(ctrl.get("synthetic") is True for ctrl in ST01_CONTROLS)
    assert len({case["id"] for case in ST01_CASES}) == len(ST01_CASES)
    assert len({ctrl["control_id"] for ctrl in ST01_CONTROLS}) == len(ST01_CONTROLS)
    assert REQUIRED_CATEGORIES <= {case["category"] for case in ST01_CASES}
    assert REQUIRED_CATEGORIES <= {ctrl["category"] for ctrl in ST01_CONTROLS}

    for fixture_file in (
        ST01_CASES_PATH,
        ST01_CONTROLS_PATH,
        ST01_README_PATH,
        PARENT_FIXTURE_PATH,
    ):
        raw = fixture_file.read_text(encoding="utf-8")
        for rx in SECRET_PATTERNS:
            assert not rx.search(raw), f"{fixture_file.name}: matched {rx.pattern}"


def test_parent_pagination_modules_are_stdlib_only_and_io_free() -> None:
    forbidden_modules = {
        "socket",
        "urllib",
        "http",
        "requests",
        "httpx",
        "aiohttp",
        "psycopg",
        "psycopg2",
        "asyncpg",
        "sqlite3",
        "subprocess",
        "os",
    }
    allowed_roots = set(sys.stdlib_module_names) | {"services"}
    forbidden_calls = {"open", "urlopen", "create_connection", "system", "popen"}
    pagination_contract_path = ROOT / "services" / "api" / "architecture" / "contracts" / "pagination.py"

    for path in (QUERY_PAGINATION_PATH, pagination_contract_path):
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=path.name)
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    top = alias.name.split(".")[0]
                    assert top in allowed_roots, f"{path.name} imports {alias.name}"
                    assert top not in forbidden_modules, f"{path.name} imports {alias.name}"
            elif isinstance(node, ast.ImportFrom) and node.module:
                if node.level == 0:
                    top = node.module.split(".")[0]
                    assert top in allowed_roots, f"{path.name} imports {node.module}"
                    assert top not in forbidden_modules, f"{path.name} imports {node.module}"
            elif isinstance(node, ast.Call):
                if isinstance(node.func, ast.Name):
                    assert node.func.id not in forbidden_calls, f"{path.name} calls {node.func.id}"
                elif isinstance(node.func, ast.Attribute):
                    assert node.func.attr not in forbidden_calls, f"{path.name} calls .{node.func.attr}"


# --- 2. Sibling ST01 & Parent T01 fixture verification ---------------------


@pytest.mark.parametrize("case", ST01_CASES, ids=[c["id"] for c in ST01_CASES])
def test_st01_positive_fixture_cases_against_parent_paginate(case: dict[str, Any]) -> None:
    op = case["op"]
    expected = case.get("expected", {})

    if op == "single_page":
        rows = _dataset(case["dataset"])
        snapshot = copy.deepcopy(rows)
        result = qp.paginate(
            rows,
            tenant_id=_tenant(case["tenant"]),
            sort_field=case["sort_field"],
            filters=case["filters"],
            limit=case["limit"],
            now=NOW,
            secret=PRIMARY_SECRET,
        )
        assert rows == snapshot, "paginate() must not mutate caller input list"
        assert [r["id"] for r in result["items"]] == expected["item_ids"]
        assert (result["next_cursor"] is not None) is expected["has_next_cursor"]

    elif op == "full_walk":
        pages = _walk_all_pages(
            _dataset(case["dataset"]),
            tenant_id=_tenant(case["tenant"]),
            sort_field=case["sort_field"],
            filters=case["filters"],
            limit=case["limit"],
        )
        assert pages == expected["pages"]
        flattened = [item_id for page_ids in pages for item_id in page_ids]
        assert flattened == expected["total_unique_ids"]
        assert len(flattened) == len(set(flattened))

    elif op == "canonical_filter_walk":
        rows = _dataset(case["dataset"])
        tenant_id = _tenant(case["tenant"])
        page1 = qp.paginate(
            rows,
            tenant_id=tenant_id,
            sort_field=case["sort_field"],
            filters=case["page1_filters"],
            limit=case["limit"],
            now=NOW,
            secret=PRIMARY_SECRET,
        )
        assert [r["id"] for r in page1["items"]] == expected["page1_ids"]
        assert page1["next_cursor"] is not None

        page2 = qp.paginate(
            rows,
            tenant_id=tenant_id,
            sort_field=case["sort_field"],
            filters=case["page2_filters"],
            cursor=page1["next_cursor"],
            limit=case["limit"],
            now=NOW,
            secret=PRIMARY_SECRET,
        )
        assert [r["id"] for r in page2["items"]] == expected["page2_ids"]
        assert (page2["next_cursor"] is not None) is expected["page2_has_next_cursor"]

    elif op == "concurrent_mutations":
        rows = _dataset(case["dataset"])
        tenant_id = _tenant(case["tenant"])
        cursor: str | None = None
        seen_ids: list[str] = []
        for step in case["steps"]:
            rows.extend(copy.deepcopy(step["append_before_fetch"]))
            page = qp.paginate(
                rows,
                tenant_id=tenant_id,
                sort_field=case["sort_field"],
                filters=case["filters"],
                cursor=cursor,
                limit=case["limit"],
                now=NOW,
                secret=PRIMARY_SECRET,
            )
            ids = [r["id"] for r in page["items"]]
            assert ids == step["expected_ids"]
            assert (page["next_cursor"] is not None) is step["expected_has_next"]
            seen_ids.extend(ids)
            cursor = page["next_cursor"]
        assert len(seen_ids) == len(set(seen_ids))

    elif op == "empty_and_exact_limit":
        tenant_id = _tenant(case["tenant"])
        empty_res = qp.paginate(
            [],
            tenant_id=tenant_id,
            sort_field=case["sort_field"],
            filters=case["filters"],
            limit=case["exact_limit"],
            now=NOW,
            secret=PRIMARY_SECRET,
        )
        assert empty_res["items"] == expected["empty_items"]
        assert (empty_res["next_cursor"] is not None) is expected["empty_has_next_cursor"]

        exact_res = qp.paginate(
            _dataset(case["dataset"]),
            tenant_id=tenant_id,
            sort_field=case["sort_field"],
            filters=case["filters"],
            limit=case["exact_limit"],
            now=NOW,
            secret=PRIMARY_SECRET,
        )
        assert [r["id"] for r in exact_res["items"]] == expected["exact_ids"]
        assert (exact_res["next_cursor"] is not None) is expected["exact_has_next_cursor"]

    elif op == "cursor_time_boundaries":
        cursor, rows, tenant_id, filters = _issue_sample_cursor(
            tenant_name=case["tenant"],
            dataset_name=case["dataset"],
            sort_field=case["sort_field"],
            filters=case["filters"],
            limit=case["limit"],
            now=NOW,
        )
        for offset_key in ("ttl_offset_seconds", "skew_offset_seconds"):
            page2 = qp.paginate(
                rows,
                tenant_id=tenant_id,
                sort_field=case["sort_field"],
                filters=filters,
                cursor=cursor,
                limit=case["limit"],
                now=NOW + case[offset_key],
                secret=PRIMARY_SECRET,
            )
            assert [r["id"] for r in page2["items"]] == expected["page2_ids"]

    elif op == "tenant_isolation_walk":
        pages_a = _walk_all_pages(
            _dataset(case["dataset_a"]),
            tenant_id=_tenant(case["tenant_a"]),
            sort_field=case["sort_field"],
            filters=case["filters"],
            limit=case["limit"],
        )
        pages_b = _walk_all_pages(
            _dataset(case["dataset_b"]),
            tenant_id=_tenant(case["tenant_b"]),
            sort_field=case["sort_field"],
            filters=case["filters"],
            limit=case["limit"],
        )
        ids_a = [i for p in pages_a for i in p]
        ids_b = [i for p in pages_b for i in p]
        assert ids_a == expected["tenant_a_ids"]
        assert ids_b == expected["tenant_b_ids"]
        assert set(ids_a).isdisjoint(set(ids_b))

    else:
        raise AssertionError(f"Unsupported ST01 fixture op: {op!r}")


@pytest.mark.parametrize("ctrl", ST01_CONTROLS, ids=[c["control_id"] for c in ST01_CONTROLS])
def test_st01_negative_controls_fail_closed_without_row_leaks(ctrl: dict[str, Any]) -> None:
    op = ctrl["operation"]
    expected = ctrl["expected"]
    cid = ctrl["control_id"]
    assert expected["must_reject"] is True
    assert expected["rows_leaked"] == 0

    if op == "literal_cursors":
        rows = _dataset("concurrent_base")
        tenant_id = _tenant("tenant_alpha")
        for token in ctrl["tokens"]:
            _assert_rejected_without_row_leak(
                lambda tok=token: qp.paginate(
                    rows,
                    tenant_id=tenant_id,
                    sort_field="observed_at",
                    filters={"category": "hardware"},
                    cursor=tok,
                    now=NOW,
                    secret=PRIMARY_SECRET,
                ),
                expected,
                f"{cid}:{token!r}",
            )

    elif op == "tamper_signature":
        cursor, rows, tenant_id, filters = _issue_sample_cursor()
        payload_part, sig_part = cursor.split(".")
        flipped = "A" if sig_part[0] != "A" else "B"
        tampered = f"{payload_part}.{flipped}{sig_part[1:]}"
        _assert_rejected_without_row_leak(
            lambda: qp.paginate(
                rows,
                tenant_id=tenant_id,
                sort_field="observed_at",
                filters=filters,
                cursor=tampered,
                now=NOW,
                secret=PRIMARY_SECRET,
            ),
            expected,
            cid,
        )

    elif op == "tamper_payload":
        cursor, rows, tenant_id, filters = _issue_sample_cursor()
        payload_b64, sig_b64 = cursor.split(".")
        padded = payload_b64 + "=" * (-len(payload_b64) % 4)
        decoded = json.loads(
            base64.urlsafe_b64decode(padded.encode("ascii")).decode("utf-8")
        )
        decoded["last_key"] = json.dumps([100, "row-synthetic-01"])
        tampered_raw = json.dumps(
            decoded, sort_keys=True, separators=(",", ":"), ensure_ascii=True
        ).encode("utf-8")
        tampered_b64 = base64.urlsafe_b64encode(tampered_raw).rstrip(b"=").decode("ascii")
        tampered_token = f"{tampered_b64}.{sig_b64}"
        _assert_rejected_without_row_leak(
            lambda: qp.paginate(
                rows,
                tenant_id=tenant_id,
                sort_field="observed_at",
                filters=filters,
                cursor=tampered_token,
                now=NOW,
                secret=PRIMARY_SECRET,
            ),
            expected,
            cid,
        )

    elif op == "wrong_secret":
        cursor, rows, tenant_id, filters = _issue_sample_cursor()
        wrong_secret = SECRET_MAP[ctrl["secret_label"]]
        _assert_rejected_without_row_leak(
            lambda: qp.paginate(
                rows,
                tenant_id=tenant_id,
                sort_field="observed_at",
                filters=filters,
                cursor=cursor,
                now=NOW,
                secret=wrong_secret,
            ),
            expected,
            cid,
        )

    elif op == "time_offset":
        cursor, rows, tenant_id, filters = _issue_sample_cursor()
        _assert_rejected_without_row_leak(
            lambda: qp.paginate(
                rows,
                tenant_id=tenant_id,
                sort_field="observed_at",
                filters=filters,
                cursor=cursor,
                now=NOW + ctrl["now_offset_seconds"],
                secret=PRIMARY_SECRET,
            ),
            expected,
            cid,
        )

    elif op == "sign_raw_payload":
        rows = _dataset("concurrent_base")
        tenant_id = _tenant("tenant_alpha")
        raw_token = _sign_raw_token(ctrl["raw_payload"], PRIMARY_SECRET)
        _assert_rejected_without_row_leak(
            lambda: qp.paginate(
                rows,
                tenant_id=tenant_id,
                sort_field="observed_at",
                filters={"category": "hardware"},
                cursor=raw_token,
                now=NOW,
                secret=PRIMARY_SECRET,
            ),
            expected,
            cid,
        )

    elif op == "sort_field_switch":
        cursor, rows, tenant_id, filters = _issue_sample_cursor(
            sort_field=ctrl["issue_sort_field"]
        )
        _assert_rejected_without_row_leak(
            lambda: qp.paginate(
                rows,
                tenant_id=tenant_id,
                sort_field=ctrl["replay_sort_field"],
                filters=filters,
                cursor=cursor,
                now=NOW,
                secret=PRIMARY_SECRET,
            ),
            expected,
            cid,
        )

    elif op == "filter_switch":
        cursor, rows, tenant_id, _ = _issue_sample_cursor(filters=ctrl["issue_filters"])
        for idx, replay_filters in enumerate(ctrl["replay_filters_variants"]):
            _assert_rejected_without_row_leak(
                lambda rf=replay_filters: qp.paginate(
                    rows,
                    tenant_id=tenant_id,
                    sort_field="observed_at",
                    filters=rf,
                    cursor=cursor,
                    now=NOW,
                    secret=PRIMARY_SECRET,
                ),
                expected,
                f"{cid}:variant-{idx}",
            )

    elif op == "tenant_switch":
        cursor, rows, _, filters = _issue_sample_cursor(tenant_name=ctrl["issue_tenant"])
        replay_tenant_id = _tenant(ctrl["replay_tenant"])
        _assert_rejected_without_row_leak(
            lambda: qp.paginate(
                rows,
                tenant_id=replay_tenant_id,
                sort_field="observed_at",
                filters=filters,
                cursor=cursor,
                now=NOW,
                secret=PRIMARY_SECRET,
            ),
            expected,
            cid,
        )

    elif op == "shared_vs_tenant_cursor_mismatch":
        tenant_id = ctrl["tenant_id"]
        resource = ctrl["resource"]
        shared_token = pagination.encode_cursor(
            pagination.CursorPosition(
                resource=resource,
                tenant_id=None,
                last_key=json.dumps([200, "row-synthetic-02"]),
                direction="next",
                issued_at=NOW,
            ),
            PRIMARY_SECRET,
        )
        tenant_token = pagination.encode_cursor(
            pagination.CursorPosition(
                resource=resource,
                tenant_id=tenant_id,
                last_key=json.dumps([200, "row-synthetic-02"]),
                direction="next",
                issued_at=NOW,
            ),
            PRIMARY_SECRET,
        )
        _assert_rejected_without_row_leak(
            lambda: pagination.decode_cursor(
                shared_token,
                PRIMARY_SECRET,
                resource=resource,
                tenant_id=tenant_id,
                now=NOW,
            ),
            expected,
            f"{cid}:shared-to-tenant",
        )
        _assert_rejected_without_row_leak(
            lambda: pagination.decode_cursor(
                tenant_token,
                PRIMARY_SECRET,
                resource=resource,
                tenant_id=None,
                now=NOW,
            ),
            expected,
            f"{cid}:tenant-to-shared",
        )

    elif op == "invalid_limits":
        rows = _dataset("concurrent_base")
        tenant_id = _tenant("tenant_alpha")
        for bad_limit in ctrl["limits"]:
            _assert_rejected_without_row_leak(
                lambda lim=bad_limit: qp.paginate(
                    rows,
                    tenant_id=tenant_id,
                    sort_field="observed_at",
                    filters={"category": "hardware"},
                    limit=lim,
                    now=NOW,
                    secret=PRIMARY_SECRET,
                ),
                expected,
                f"{cid}:limit={bad_limit}",
            )

    else:
        raise AssertionError(f"Unsupported control operation: {op!r}")


def test_parent_t01_fixture_execution_matches_contract() -> None:
    assert PARENT_FIXTURE_DATA["contract_version"] == qp.CONTRACT_VERSION
    rows = [dict(row) for row in PARENT_FIXTURE_DATA["rows"]]
    tenant_id = PARENT_FIXTURE_DATA["tenant_id"]
    sort_field = PARENT_FIXTURE_DATA["sort_field"]
    filters = PARENT_FIXTURE_DATA["filters"]

    pages = _walk_all_pages(
        rows,
        tenant_id=tenant_id,
        sort_field=sort_field,
        filters=filters,
        limit=2,
    )
    assert pages == [["r1", "r2"], ["r3", "r4"], ["r5"]]

    page1 = qp.paginate(
        rows,
        tenant_id=tenant_id,
        sort_field=sort_field,
        filters=filters,
        limit=2,
        now=NOW,
        secret=PRIMARY_SECRET,
    )
    rows.append({"id": "r6", "observed_at": 500})
    page2 = qp.paginate(
        rows,
        tenant_id=tenant_id,
        sort_field=sort_field,
        filters=filters,
        cursor=page1["next_cursor"],
        limit=2,
        now=NOW,
        secret=PRIMARY_SECRET,
    )
    page3 = qp.paginate(
        rows,
        tenant_id=tenant_id,
        sort_field=sort_field,
        filters=filters,
        cursor=page2["next_cursor"],
        limit=2,
        now=NOW,
        secret=PRIMARY_SECRET,
    )
    assert [r["id"] for r in page2["items"]] == ["r3", "r4"]
    assert [r["id"] for r in page3["items"]] == ["r5", "r6"]
    assert page3["next_cursor"] is None


# --- 3. Package-specific invariant verification -----------------------------


def test_invariant_deterministic_tie_break_across_permutations_and_page_sizes() -> None:
    base_rows = _dataset("tie_break_devices")
    tenant_id = _tenant("tenant_alpha")
    expected_order = sorted(base_rows, key=lambda r: (r["observed_at"], r["id"]))
    expected_ids = [r["id"] for r in expected_order]

    rng = random.Random(1000)
    for limit in (1, 2, 3, 4, 7, 50):
        baseline_pages = _walk_all_pages(
            base_rows,
            tenant_id=tenant_id,
            sort_field="observed_at",
            filters={"category": "hardware"},
            limit=limit,
        )
        assert [i for p in baseline_pages for i in p] == expected_ids
        assert all(len(p) == limit for p in baseline_pages[:-1])
        assert 1 <= len(baseline_pages[-1]) <= limit

        for _ in range(4):
            shuffled = copy.deepcopy(base_rows)
            rng.shuffle(shuffled)
            assert (
                _walk_all_pages(
                    shuffled,
                    tenant_id=tenant_id,
                    sort_field="observed_at",
                    filters={"category": "hardware"},
                    limit=limit,
                )
                == baseline_pages
            )


def test_invariant_concurrent_tied_append_boundary_behavior() -> None:
    rows = _dataset("concurrent_base")
    tenant_id = _tenant("tenant_alpha")
    filters = {"category": "hardware"}

    page1 = qp.paginate(
        rows,
        tenant_id=tenant_id,
        sort_field="observed_at",
        filters=filters,
        limit=2,
        now=NOW,
        secret=PRIMARY_SECRET,
    )
    assert [r["id"] for r in page1["items"]] == ["row-synthetic-01", "row-synthetic-02"]

    # Insert one tied row strictly before the boundary ID ("row-synthetic-01b" < "row-synthetic-02")
    # and one tied row strictly after ("row-synthetic-02b" > "row-synthetic-02").
    rows.append({"id": "row-synthetic-01b", "observed_at": 200})
    rows.append({"id": "row-synthetic-02b", "observed_at": 200})

    page2 = qp.paginate(
        rows,
        tenant_id=tenant_id,
        sort_field="observed_at",
        filters=filters,
        cursor=page1["next_cursor"],
        limit=2,
        now=NOW,
        secret=PRIMARY_SECRET,
    )
    assert [r["id"] for r in page2["items"]] == ["row-synthetic-02b", "row-synthetic-03"]

    page3 = qp.paginate(
        rows,
        tenant_id=tenant_id,
        sort_field="observed_at",
        filters=filters,
        cursor=page2["next_cursor"],
        limit=2,
        now=NOW,
        secret=PRIMARY_SECRET,
    )
    assert [r["id"] for r in page3["items"]] == ["row-synthetic-04", "row-synthetic-05"]
    assert page3["next_cursor"] is None


def test_invariant_cursor_opacity_and_canonical_keyset_binding() -> None:
    cursor, _, tenant_id, filters = _issue_sample_cursor(
        filters={"z_key": "two", "a_key": "one"}
    )
    assert cursor.count(".") == 1
    assert tenant_id not in cursor
    assert "row-synthetic-02" not in cursor

    expected_resource = qp._canonical("observed_at", {"a_key": "one", "z_key": "two"})
    pos = pagination.decode_cursor(
        cursor,
        PRIMARY_SECRET,
        resource=expected_resource,
        tenant_id=tenant_id,
        now=NOW,
    )
    assert pos.resource == expected_resource
    assert pos.tenant_id == tenant_id
    assert pos.direction == "next"
    assert pos.issued_at == NOW
    assert json.loads(pos.last_key) == [200, "row-synthetic-02"]


def test_invariant_tamper_stale_cross_tenant_and_boundary_rejections() -> None:
    cursor, rows, tenant_id, filters = _issue_sample_cursor()
    payload_b64, sig_b64 = cursor.split(".")

    # Any data-bit flip across payload or signature must fail closed.
    def _flip_b64_msb(ch: str) -> str:
        return "A" if ch == "g" else "g"

    for bad_token in (
        f"{_flip_b64_msb(payload_b64[0])}{payload_b64[1:]}.{sig_b64}",
        f"{payload_b64[:-1]}{_flip_b64_msb(payload_b64[-1])}.{sig_b64}",
        f"{payload_b64}.{_flip_b64_msb(sig_b64[0])}{sig_b64[1:]}",
        f"{payload_b64}.{sig_b64[:-1]}{_flip_b64_msb(sig_b64[-1])}",
        f"{payload_b64}.{sig_b64[:-2]}",
        12345,
        ".",
        "==.==",
    ):
        _assert_rejected_without_row_leak(
            lambda tok=bad_token: qp.paginate(
                rows,
                tenant_id=tenant_id,
                sort_field="observed_at",
                filters=filters,
                cursor=tok,  # type: ignore[arg-type]
                now=NOW,
                secret=PRIMARY_SECRET,
            ),
            {"exception": "ContractValidationError", "error_code": "UAD_REQ_INVALID_CURSOR"},
            f"bad_token={bad_token!r}",
        )

    _assert_rejected_without_row_leak(
        lambda: pagination.decode_cursor(
            None,  # type: ignore[arg-type]
            PRIMARY_SECRET,
            resource=qp._canonical("observed_at", filters),
            tenant_id=tenant_id,
            now=NOW,
        ),
        {"exception": "ContractValidationError", "error_code": "UAD_REQ_INVALID_CURSOR"},
        "decode_cursor(None)",
    )

    # Exact TTL (+300s vs +301s) and skew (-60s vs -61s) boundaries.
    assert (
        len(
            qp.paginate(
                rows,
                tenant_id=tenant_id,
                sort_field="observed_at",
                filters=filters,
                cursor=cursor,
                limit=2,
                now=NOW + pagination.DEFAULT_CURSOR_TTL_SECONDS,
                secret=PRIMARY_SECRET,
            )["items"]
        )
        == 2
    )
    assert (
        len(
            qp.paginate(
                rows,
                tenant_id=tenant_id,
                sort_field="observed_at",
                filters=filters,
                cursor=cursor,
                limit=2,
                now=NOW - pagination.MAX_CLOCK_SKEW_SECONDS,
                secret=PRIMARY_SECRET,
            )["items"]
        )
        == 2
    )

    for offset in (pagination.DEFAULT_CURSOR_TTL_SECONDS + 1, -(pagination.MAX_CLOCK_SKEW_SECONDS + 1)):
        _assert_rejected_without_row_leak(
            lambda off=offset: qp.paginate(
                rows,
                tenant_id=tenant_id,
                sort_field="observed_at",
                filters=filters,
                cursor=cursor,
                limit=2,
                now=NOW + off,
                secret=PRIMARY_SECRET,
            ),
            {"exception": "ContractValidationError", "error_code": "UAD_REQ_INVALID_CURSOR"},
            f"offset={offset}",
        )

    # Cross-tenant replay rejected even against identical rows.
    for other_tenant in (_tenant("tenant_beta"), "tenant-synthetic-gamma-003", ""):
        _assert_rejected_without_row_leak(
            lambda t=other_tenant: qp.paginate(
                rows,
                tenant_id=t,
                sort_field="observed_at",
                filters=filters,
                cursor=cursor,
                limit=2,
                now=NOW,
                secret=PRIMARY_SECRET,
            ),
            {"exception": "ContractValidationError", "error_code": "UAD_REQ_INVALID_CURSOR"},
            f"other_tenant={other_tenant!r}",
        )

    # Secret length and limit bounds fail closed.
    for bad_secret in (b"too-short-synthetic-key", "not-bytes-synthetic-key"):
        with pytest.raises(ValueError):
            qp.paginate(
                rows,
                tenant_id=tenant_id,
                sort_field="observed_at",
                filters=filters,
                limit=2,
                now=NOW,
                secret=bad_secret,  # type: ignore[arg-type]
            )

    assert len(
        qp.paginate(
            rows,
            tenant_id=tenant_id,
            sort_field="observed_at",
            filters=filters,
            limit=1,
            now=NOW,
            secret=PRIMARY_SECRET,
        )["items"]
    ) == 1
    assert len(
        qp.paginate(
            rows,
            tenant_id=tenant_id,
            sort_field="observed_at",
            filters=filters,
            limit=qp.MAX_PAGE_LIMIT,
            now=NOW,
            secret=PRIMARY_SECRET,
        )["items"]
    ) == len(rows)

    for bad_now in (True, "1735689600"):
        with pytest.raises(ValueError):
            pagination.decode_cursor(
                cursor,
                PRIMARY_SECRET,
                resource=qp._canonical("observed_at", filters),
                tenant_id=tenant_id,
                now=bad_now,  # type: ignore[arg-type]
            )


# --- 4. Scoped verification report & explicit unexercised capabilities ------


def test_scoped_verification_report_and_unexercised_capabilities() -> None:
    report = build_contract_verification_report()
    assert report["work_item"] == "UAD-E13-WP14-T01-ST02"
    assert report["issue"] == 1000
    assert report["parent_issue"] == 973
    assert report["sibling_fixture_issue"] == 999
    assert report["contract"] == "uad.e13.query.pagination"
    assert report["contract_version"] == "1.0.0"
    assert report["max_page_limit"] == 200
    assert report["cursor_version"] == 1
    assert report["default_ttl_seconds"] == 300
    assert report["max_clock_skew_seconds"] == 60
    assert report["invariant"] == INVARIANT_STATEMENT
    assert report["exercised"] == {
        "st01_cases": 10,
        "st01_negative_controls": 14,
        "parent_fixture_rows": 5,
        "categories": [
            "concurrent_append",
            "duplicate_sort_key",
            "invalid_cursor",
            "tenant_switch",
        ],
    }
    assert report["offline_only"] is True
    assert report["synthetic_only"] is True
    assert report["live_network_used"] is False
    assert report["live_database_used"] is False

    unexercised = report["unexercised_capabilities"]
    assert len(unexercised) == 6
    seen_ids: set[str] = set()
    for item in unexercised:
        assert item["id"] and item["id"] not in seen_ids
        seen_ids.add(item["id"])
        assert item["capability"]
        assert item["boundary"]
        assert item["verified_offline"] is False
        assert item["reason"]
