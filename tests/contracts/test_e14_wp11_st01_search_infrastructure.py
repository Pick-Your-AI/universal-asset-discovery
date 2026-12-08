"""Offline contract tests for UAD-E14-WP11-T01-ST01 (#1061).

Exercises every synthetic fixture case and negative control at
``tests/fixtures/uad/e14/search/index/`` against the parent T01 module
(``database/search/index/verify_db_search_index.py``), forward/rollback DDL
(``search_index.sql`` / ``search_index_rollback.sql``), parent golden fixture
(``database/search/index/fixtures/normalization-cases.json``), and checked
contract (``docs/architecture/contracts/e14-11-search-index.md``).

Covers:
- Different tenants sharing identical and punctuation-variant tokens under
  ``FORCE ROW LEVEL SECURITY`` isolation.
- Explicit text normalization (NFKC, ASCII-only lowercasing, ASCII punctuation
  and whitespace collapse).
- Unsupported locale preservation (non-ASCII characters preserved verbatim,
  never silently folded or stripped).
- Data-plane scoping across ``hardware_catalog``, ``software_catalog``, and
  ``user_data`` search indexes.

Python 3.12+ stdlib + pytest only, 100% offline, synthetic data only.
"""
from __future__ import annotations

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
T01_DIR = ROOT / "database" / "search" / "index"
VERIFY_PATH = T01_DIR / "verify_db_search_index.py"
PARENT_FIXTURE_PATH = T01_DIR / "fixtures" / "normalization-cases.json"
FIXTURE_DIR = ROOT / "tests" / "fixtures" / "uad" / "e14" / "search" / "index"
CASES_PATH = FIXTURE_DIR / "cases.json"
CONTROLS_PATH = FIXTURE_DIR / "negative-controls.json"
README_PATH = FIXTURE_DIR / "README.md"
CONTRACT_DOC_PATH = ROOT / "docs" / "architecture" / "contracts" / "e14-11-search-index.md"
WORK_ITEM_PATH = ROOT / "prompts" / "work-items" / "UAD-E14-WP11-T01-ST01.md"


def _load_t01_verifier(name: str = "verify_db_search_index_st01_1061") -> Any:
    """Load parent T01 verify_db_search_index.py with sys.modules registered first."""
    if name in sys.modules:
        return sys.modules[name]
    spec = importlib.util.spec_from_file_location(name, VERIFY_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


v = _load_t01_verifier()
FORWARD_SQL: str = v.FORWARD.read_text(encoding="utf-8")
ROLLBACK_SQL: str = v.ROLLBACK.read_text(encoding="utf-8")
PARENT_FIXTURE: dict[str, Any] = v.load(PARENT_FIXTURE_PATH)
CONTRACT_DOC: str = CONTRACT_DOC_PATH.read_text(encoding="utf-8")

CASES_DATA: dict[str, Any] = json.loads(CASES_PATH.read_text(encoding="utf-8"))
CONTROLS_DATA: dict[str, Any] = json.loads(CONTROLS_PATH.read_text(encoding="utf-8"))

NORMALIZATION_CASES: list[dict[str, Any]] = CASES_DATA["normalization_cases"]
SEARCH_CASES: list[dict[str, Any]] = CASES_DATA["cases"]
CONTROLS: list[dict[str, Any]] = CONTROLS_DATA["controls"]

TENANT_ISOLATION_CONTROLS = [c for c in CONTROLS if c["kind"] == "tenant_isolation_negative"]
NORMALIZATION_CONTROLS = [c for c in CONTROLS if c["kind"] == "normalization_negative"]
DDL_MUTATION_CONTROLS = [c for c in CONTROLS if c["kind"] == "ddl_mutation"]
PLANE_BOUNDARY_CONTROLS = [c for c in CONTROLS if c["kind"] == "plane_boundary_negative"]


def _find_forbidden_keys(obj: Any, forbidden: set[str]) -> list[str]:
    hits: list[str] = []
    if isinstance(obj, dict):
        for key, value in obj.items():
            if key in forbidden:
                hits.append(key)
            hits.extend(_find_forbidden_keys(value, forbidden))
    elif isinstance(obj, list):
        for item in obj:
            hits.extend(_find_forbidden_keys(item, forbidden))
    return hits


class OfflineSearchIndexStore:
    """In-memory offline mirror of the E14-11 search indexes and RLS isolation."""

    def __init__(self, seed: dict[str, Any], normalizer=v.normalize_search_text_py) -> None:
        self._seed = seed
        self._norm = normalizer

    def _query_user_data(
        self,
        table: str,
        session_tenant_id: str | None,
        query: dict[str, Any],
    ) -> list[dict[str, Any]]:
        # FORCE ROW LEVEL SECURITY fails closed when uad.tenant_id is unset/blank.
        if not session_tenant_id:
            return []

        rows = [
            row for row in self._seed["user_data"][table]
            if row["tenant_id"] == session_tenant_id
        ]
        kind = query["kind"]
        if table == "device_identifiers" and kind == "normalized_substring":
            needle = self._norm(query["term"])
            matches: list[dict[str, Any]] = []
            for row in rows:
                norm_val = self._norm(row["identifier"])
                if needle in norm_val:
                    matches.append({"row_id": row["row_id"], "tenant_id": row["tenant_id"], "normalized": norm_val})
            return matches

        if table == "software_installations" and kind == "normalized_substring":
            needle = self._norm(query["term"])
            matches = []
            for row in rows:
                nv = row["normalized_value"]
                raw_text = nv.get("name")
                if raw_text is None:
                    raw_text = nv.get("field_name")
                if raw_text is None:
                    raw_text = ""
                norm_val = self._norm(raw_text)
                if needle in norm_val:
                    matches.append(
                        {
                            "row_id": row["installation_id"],
                            "tenant_id": row["tenant_id"],
                            "normalized": norm_val,
                        }
                    )
            return matches

        if table == "device_variables" and kind == "exact_variable_name":
            target_name = query["name"]
            return [
                {"row_id": row["variable_event_id"], "tenant_id": row["tenant_id"]}
                for row in rows
                if row["name"] == target_name
            ]

        raise ValueError(f"Unsupported user_data query {kind!r} on {table!r}")

    def _query_hardware_catalog(self, table: str, query: dict[str, Any]) -> list[dict[str, Any]]:
        rows = self._seed["hardware_catalog"][table]
        kind = query["kind"]
        if kind == "normalized_substring":
            needle = self._norm(query["term"])
            field_map = {
                "vendors": ("vendor_id", "name"),
                "products": ("product_id", "title"),
                "aliases": ("alias_id", "alias"),
            }
            id_col, text_col = field_map[table]
            matches = []
            for row in rows:
                norm_val = self._norm(row[text_col])
                if needle in norm_val:
                    matches.append({"row_id": row[id_col], "normalized": norm_val})
            return matches

        if table == "identifiers" and kind == "hw_identifier":
            ns = query["namespace"]
            val_lower = query["value"].lower()
            return [
                {"row_id": row["identifier_id"]}
                for row in rows
                if row["namespace"] == ns and row["value"].lower() == val_lower
            ]

        raise ValueError(f"Unsupported hardware_catalog query {kind!r} on {table!r}")

    def _query_software_catalog(self, table: str, query: dict[str, Any]) -> list[dict[str, Any]]:
        rows = self._seed["software_catalog"][table]
        kind = query["kind"]
        if kind == "normalized_substring":
            needle = self._norm(query["term"])
            matches = []
            for row in rows:
                if table == "software_products":
                    row_id = row["product_id"]
                    raw_text = f"{row['publisher']} {row['product_name']} {row.get('family') or ''}"
                elif table == "software_product_aliases":
                    row_id = f"{row['product_id']}:{row['ecosystem']}"
                    raw_text = row["alias"]
                elif table == "software_packages":
                    row_id = row["package_id"]
                    raw_text = f"{row.get('namespace') or ''} {row['name']}"
                else:
                    raise ValueError(f"Unsupported software_catalog table {table!r}")
                norm_val = self._norm(raw_text)
                if needle in norm_val:
                    matches.append({"row_id": row_id, "normalized": norm_val})
            return matches

        if table == "software_packages" and kind == "sw_package_identifier":
            pkg_type = query["package_type"]
            pkg_name = query["name"]
            return [
                {"row_id": row["package_id"]}
                for row in rows
                if row["package_type"] == pkg_type and row["name"] == pkg_name
            ]

        raise ValueError(f"Unsupported software_catalog query {kind!r} on {table!r}")

    def search(
        self,
        plane: str,
        table: str,
        session_tenant_id: str | None,
        query: dict[str, Any],
    ) -> list[dict[str, Any]]:
        if plane == "user_data":
            return self._query_user_data(table, session_tenant_id, query)
        if plane == "hardware_catalog":
            return self._query_hardware_catalog(table, query)
        if plane == "software_catalog":
            return self._query_software_catalog(table, query)
        raise ValueError(f"Unknown plane: {plane!r}")


STORE = OfflineSearchIndexStore(CASES_DATA["seed"])


def test_fixture_layout_synthetic_markers_and_repo_hygiene() -> None:
    assert FIXTURE_DIR.is_dir()
    assert README_PATH.is_file()
    assert CASES_PATH.is_file()
    assert CONTROLS_PATH.is_file()
    assert CONTRACT_DOC_PATH.is_file()
    assert WORK_ITEM_PATH.is_file()

    # Repo hygiene: no top-level db/ and no stray __init__.py in non-package dirs.
    assert not (ROOT / "db").exists()
    for no_init_dir in (
        ROOT / "tests" / "contracts",
        FIXTURE_DIR,
        ROOT / "docs",
        ROOT / "schemas",
        ROOT / "collectors",
        ROOT / "apps",
        ROOT / "tests" / "integration",
    ):
        assert not (no_init_dir / "__init__.py").exists(), no_init_dir

    for data in (CASES_DATA, CONTROLS_DATA):
        assert data["contract"] == "uad.e14.search.index"
        assert data["contract_version"] == "1.0.0"
        assert data["issue"] == 1061
        assert data["work_item"] == "UAD-E14-WP11-T01-ST01"
        assert data["parent_work_item"] == "UAD-E14-WP11-T01"
        assert data["synthetic"] is True
        assert data["synthetic_only"] is True
        assert data["contains_real_pii_or_serials"] is False

    assert all(case.get("synthetic") is True and case.get("name") for case in SEARCH_CASES)
    assert all(ctrl.get("synthetic") is True and ctrl.get("control_id") for ctrl in CONTROLS)
    assert len({c["name"] for c in SEARCH_CASES}) == len(SEARCH_CASES)
    assert len({c["control_id"] for c in CONTROLS}) == len(CONTROLS)

    required_case_categories = {
        "shared_tokens_tenant_isolation",
        "punctuation_and_nfkc",
        "unsupported_locale",
        "data_plane_scoping",
    }
    assert required_case_categories <= {c["category"] for c in SEARCH_CASES}
    assert {"tenant_isolation", "unsupported_locale", "punctuation", "data_plane_scoping"} <= {
        c["category"] for c in CONTROLS
    }


def test_offline_execution_uses_no_network() -> None:
    with unittest.mock.patch.object(
        socket.socket,
        "connect",
        side_effect=AssertionError("Network access is forbidden in offline ST01 tests"),
    ):
        assert v.check_static(FORWARD_SQL, ROLLBACK_SQL, PARENT_FIXTURE) == []
        assert v.check_static(FORWARD_SQL, ROLLBACK_SQL, {"cases": NORMALIZATION_CASES}) == []


def test_parent_normalization_cases_preserved_and_sql_functions_identical() -> None:
    st01_norm_by_id = {c["case_id"]: c for c in NORMALIZATION_CASES}
    for parent_case in PARENT_FIXTURE["cases"]:
        cid = parent_case["case_id"]
        assert cid in st01_norm_by_id, f"Missing parent golden case {cid}"
        assert st01_norm_by_id[cid]["input"] == parent_case["input"]
        assert st01_norm_by_id[cid]["expected"] == parent_case["expected"]

    # All three schemas must define identical IMMUTABLE PARALLEL SAFE SQL normalization functions.
    fn_bodies = re.findall(
        r"CREATE FUNCTION (hardware_catalog|software_catalog|user_data)\.normalize_search_text"
        r"\(input text\) RETURNS text\s+LANGUAGE sql IMMUTABLE PARALLEL SAFE AS \$\$(.*?)\$\$;",
        FORWARD_SQL,
        re.S,
    )
    assert [schema for schema, _ in fn_bodies] == [
        "hardware_catalog",
        "software_catalog",
        "user_data",
    ]
    normalized_bodies = {" ".join(body.split()) for _, body in fn_bodies}
    assert len(normalized_bodies) == 1
    body_sql = next(iter(normalized_bodies))
    assert "normalize(coalesce(input, ''), NFKC)" in body_sql
    assert "'ABCDEFGHIJKLMNOPQRSTUVWXYZ'" in body_sql
    assert "'abcdefghijklmnopqrstuvwxyz'" in body_sql
    assert "'[]!\"#$%&''()*+,./:;<=>?@[\\\\^_`{|}~ -]+'" in body_sql
    assert "btrim(" in body_sql


@pytest.mark.parametrize("case", NORMALIZATION_CASES, ids=[c["case_id"] for c in NORMALIZATION_CASES])
def test_normalization_cases_match_parent_python_mirror(case: dict[str, Any]) -> None:
    actual = v.normalize_search_text_py(case["input"])
    assert actual == case["expected"], case["case_id"]


@pytest.mark.parametrize("case", SEARCH_CASES, ids=[c["name"] for c in SEARCH_CASES])
def test_search_index_fixture_cases(case: dict[str, Any]) -> None:
    # Verify referenced index exists in the parent T01 DDL inventory for the same plane/table.
    index_name = case["index"]
    assert index_name in v.EXPECTED_INDEXES, index_name
    assert v.EXPECTED_INDEXES[index_name] == (case["plane"], case["table"])

    results = STORE.search(
        plane=case["plane"],
        table=case["table"],
        session_tenant_id=case["session_tenant_id"],
        query=case["query"],
    )
    expected = case["expected"]

    assert len(results) == expected["count"], case["name"]
    assert [r["row_id"] for r in results] == expected["row_ids"], case["name"]

    if "tenant_ids" in expected:
        assert sorted({r["tenant_id"] for r in results}) == sorted(expected["tenant_ids"]), case["name"]

    if "normalized_values" in expected:
        assert sorted({r["normalized"] for r in results}) == sorted(expected["normalized_values"]), case["name"]


@pytest.mark.parametrize("ctrl", TENANT_ISOLATION_CONTROLS, ids=[c["control_id"] for c in TENANT_ISOLATION_CONTROLS])
def test_negative_control_tenant_isolation(ctrl: dict[str, Any]) -> None:
    results = STORE.search(
        plane=ctrl["plane"],
        table=ctrl["table"],
        session_tenant_id=ctrl["session_tenant_id"],
        query=ctrl["query"],
    )
    assert len(results) == ctrl["expect"]["count"] == 0, ctrl["control_id"]
    assert results == ctrl["expect"]["row_ids"] == [], ctrl["control_id"]


@pytest.mark.parametrize("ctrl", NORMALIZATION_CONTROLS, ids=[c["control_id"] for c in NORMALIZATION_CONTROLS])
def test_negative_control_normalization_and_unsupported_locale(ctrl: dict[str, Any]) -> None:
    actual = v.normalize_search_text_py(ctrl["input"])
    assert actual == ctrl["expected"], ctrl["control_id"]
    for forbidden in ctrl["forbidden_outputs"]:
        assert actual != forbidden, (ctrl["control_id"], actual, forbidden)


@pytest.mark.parametrize("ctrl", DDL_MUTATION_CONTROLS, ids=[c["control_id"] for c in DDL_MUTATION_CONTROLS])
def test_negative_control_ddl_and_rollback_mutations(ctrl: dict[str, Any]) -> None:
    forward_sql = FORWARD_SQL
    rollback_sql = ROLLBACK_SQL
    target = ctrl["target"]
    if target == "forward_sql":
        assert ctrl["replace_target"] in forward_sql, ctrl["control_id"]
        forward_sql = forward_sql.replace(ctrl["replace_target"], ctrl["replace_with"], 1)
    elif target == "rollback_sql":
        assert ctrl["replace_target"] in rollback_sql, ctrl["control_id"]
        rollback_sql = rollback_sql.replace(ctrl["replace_target"], ctrl["replace_with"], 1)
    else:
        raise AssertionError(f"Unknown mutation target: {target}")

    problems = v.check_static(forward_sql, rollback_sql, PARENT_FIXTURE)
    assert any(ctrl["expect_problem_substring"] in p for p in problems), (
        ctrl["control_id"],
        problems,
    )


@pytest.mark.parametrize("ctrl", PLANE_BOUNDARY_CONTROLS, ids=[c["control_id"] for c in PLANE_BOUNDARY_CONTROLS])
def test_negative_control_no_unit_data_in_catalog_planes(ctrl: dict[str, Any]) -> None:
    forbidden = set(ctrl["forbidden_keys"])
    for plane in ("hardware_catalog", "software_catalog"):
        hits = _find_forbidden_keys(CASES_DATA["seed"][plane], forbidden)
        assert hits == [], (ctrl["control_id"], plane, hits)

    for index_name, (schema, _) in v.EXPECTED_INDEXES.items():
        if index_name not in v.USER_DATA_INDEXES:
            assert schema in ("hardware_catalog", "software_catalog")
            stmt = FORWARD_SQL.split(f"CREATE INDEX {index_name}")[1].split(";")[0]
            for key in forbidden:
                assert key not in stmt, (ctrl["control_id"], index_name, key)


def test_rollback_keeps_shared_extensions_and_contract_doc_matches() -> None:
    assert "DROP EXTENSION" not in re.sub(r"--[^\n]*", "", ROLLBACK_SQL)
    assert "`db/search/index/`" in CONTRACT_DOC
    assert "`database/search/index/`" in CONTRACT_DOC
    assert "normalize_search_text" in CONTRACT_DOC
    assert "FORCE ROW LEVEL SECURITY" in CONTRACT_DOC
    for index_name in v.EXPECTED_INDEXES:
        assert f"`{index_name}`" in CONTRACT_DOC, index_name
