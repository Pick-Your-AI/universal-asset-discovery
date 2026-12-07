"""Offline stdlib-only contract verification suite for UAD-E15-WP06-T01-ST02 (#1120).

Verifies the E15-06 Hardware Revision Comparison contract
(``docs/architecture/contracts/e15-06-hardware-compare.md``) and parent T01
implementation under ``apps/dashboard/hardware/compare/`` (#1091) against the
sibling ST01 synthetic fixtures under ``tests/fixtures/uad/e15/hardware/compare/``
(#1119), parent T01 fixtures (``apps/dashboard/hardware/compare/fixtures.json``),
and the E13-09 hardware catalog API fixture
(``services/api/catalog/hardware/fixtures.json``).

Package-specific invariant verified:
    No inferred performance/spec difference for missing values; display units,
    verified and disputed values.

Python 3.12+ standard library only (plus pytest runner), 100% offline, zero
network or database I/O, synthetic data only. Records explicit ``unknown``,
``not_run``, and ``not_supported`` statuses, ``passive_discovery_only: true``,
``operational_approval_granted: false``, and unexercised capabilities without
mutating existing fixtures, receipts, or documentation.
"""

from __future__ import annotations

import ast
import copy
import hashlib
import importlib.util
import json
import math
from pathlib import Path
import re
import socket
import subprocess
import sys
import tempfile
from typing import Any
import unittest.mock
from urllib.parse import quote

import pytest

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from services.api.architecture.contracts import boundaries, request_context  # noqa: E402
from services.api.catalog.hardware import hardware_catalog_api as catalog_api  # noqa: E402
from apps.dashboard.architecture.shell import dashboard_security as shell_security  # noqa: E402
from apps.dashboard.hardware.browse import hardware_browse_routes as browse_routes  # noqa: E402
from apps.dashboard.hardware.compare import (  # noqa: E402
    e15_wp06_compare_two_catalog_hardware_revisions_with_scop_model as model,
    e15_wp06_compare_two_catalog_hardware_revisions_with_scop_routes as routes,
)

WORK_ITEM_ID = "UAD-E15-WP06-T01-ST02"
ISSUE_NUMBER = 1120
PARENT_WORK_ITEM_ID = "UAD-E15-WP06-T01"
PARENT_ISSUE_NUMBER = 1091
SIBLING_WORK_ITEM_ID = "UAD-E15-WP06-T01-ST01"
SIBLING_ISSUE_NUMBER = 1119
INVARIANT_STATEMENT = (
    "No inferred performance/spec difference for missing values; "
    "display units, verified and disputed values."
)

PARENT_DIR = ROOT / "apps" / "dashboard" / "hardware" / "compare"
MODEL_PATH = (
    PARENT_DIR / "e15_wp06_compare_two_catalog_hardware_revisions_with_scop_model.py"
)
ROUTES_PATH = (
    PARENT_DIR / "e15_wp06_compare_two_catalog_hardware_revisions_with_scop_routes.py"
)
PARENT_FIXTURE_PATH = PARENT_DIR / "fixtures.json"
PARENT_TEST_PATH = (
    PARENT_DIR / "test_e15_wp06_compare_two_catalog_hardware_revisions_with_scop.py"
)

API_FIXTURE_PATH = ROOT / "services" / "api" / "catalog" / "hardware" / "fixtures.json"

ST01_FIXTURE_DIR = ROOT / "tests" / "fixtures" / "uad" / "e15" / "hardware" / "compare"
ST01_CASES_PATH = ST01_FIXTURE_DIR / "cases.json"
ST01_CONTROLS_PATH = ST01_FIXTURE_DIR / "negative-controls.json"
ST01_README_PATH = ST01_FIXTURE_DIR / "README.md"
ST01_TEST_PATH = (
    ROOT / "tests" / "contracts" / "test_e15_wp06_st01_hardware_revision_comparison.py"
)

CONTRACT_DOC_PATH = (
    ROOT / "docs" / "architecture" / "contracts" / "e15-06-hardware-compare.md"
)
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"
PLATFORM_MATRIX_PATH = ROOT / "project" / "platform-matrix.yaml"
WORK_ITEM_PATH = ROOT / "prompts" / "work-items" / "UAD-E15-WP06-T01-ST02.md"
PARENT_WORK_ITEM_PATH = ROOT / "prompts" / "work-items" / "UAD-E15-WP06-T01.md"
ST01_WORK_ITEM_PATH = ROOT / "prompts" / "work-items" / "UAD-E15-WP06-T01-ST01.md"

SECRET = b"synthetic-e15-hardware-compare-st02-key"
SYNTHETIC_TENANT_ID = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
SYNTHETIC_DEVICE_UUID = "15941709-aeca-49bd-bad5-7bda6f21a620"

FORBIDDEN_RUNTIME_IMPORTS: frozenset[str] = frozenset(
    {
        "aiohttp",
        "asyncio",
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

FORBIDDEN_OUTPUT_TOKENS: tuple[str, ...] = (
    "serial",
    "tenant_id",
    "user_id",
    "device_id",
    "device_uuid",
    "udid",
    "hostname",
    "mac_address",
    "asset_tag",
    "system_uuid",
    "smbios_uuid",
    "enrollment_id",
    "observation_id",
    "installation_id",
    "raw_value",
    "raw_payload",
    SYNTHETIC_DEVICE_UUID,
    SYNTHETIC_TENANT_ID,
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
        "id": "browser-dom-css-contrast-rendering",
        "capability": "Live browser DOM, layout, and computed CSS contrast rendering",
        "status": "not_run",
        "reason": (
            "Deferred in E15-06 Section 10: no browser, DOM, or CSS engine is invoked; "
            "accessibility semantics are verified via structural model contracts."
        ),
        "contract_deferred_keyword": "no browser, dom, or css rendering",
    },
    {
        "id": "live-catalog-http-transport",
        "capability": "Live HTTP/ASGI catalog API network calls and wire transport",
        "status": "not_run",
        "reason": (
            "Deferred in E15-06 Section 10: verification executes strictly offline against "
            "recorded E13-09 revision documents and synthetic overlays."
        ),
        "contract_deferred_keyword": "no live api calls",
    },
    {
        "id": "platform-matrix-target-verification",
        "capability": "Host OS collector execution across project/platform-matrix.yaml targets",
        "status": "not_supported",
        "reason": (
            "Deferred in E15-06 Section 10: project/platform-matrix.yaml remains "
            "not-yet-verified and passive dashboard comparison performs zero host probing."
        ),
        "contract_deferred_keyword": "not-yet-verified",
    },
    {
        "id": "active-compute-participation-and-db-writes",
        "capability": "Active compute participation, opt-in mutations, and PostgreSQL writes",
        "status": "not_supported",
        "reason": (
            "Read-only shared-plane comparison view (capabilities.read_only=true, "
            "operational_approval_granted=false, passive_discovery_only=true); never touches "
            "user_data or compute opt-in state."
        ),
        "contract_deferred_keyword": "recorded e13-09 revision documents",
    },
)

CASES_DATA: dict[str, Any] = json.loads(ST01_CASES_PATH.read_text(encoding="utf-8"))
CONTROLS_DATA: dict[str, Any] = json.loads(ST01_CONTROLS_PATH.read_text(encoding="utf-8"))
CASES: list[dict[str, Any]] = CASES_DATA["cases"]
ROUTE_CASES: list[dict[str, Any]] = CASES_DATA["routes"]
QUERY_CASES: list[dict[str, Any]] = CASES_DATA["query_states"]
STATE_CASES: list[dict[str, Any]] = CASES_DATA["states"]
CONTROLS: list[dict[str, Any]] = CONTROLS_DATA["controls"]
NOW: int = CASES_DATA["now"]
REQUEST_ID: str = CASES_DATA["request_id"]
REVISION_IDS: dict[str, str] = CASES_DATA["revision_ids"]
PRODUCT_IDS: dict[str, str] = CASES_DATA["product_ids"]

EXCEPTION_TYPES: dict[str, type[Exception]] = {
    "CatalogLeakError": catalog_api.CatalogLeakError,
    "ShellSecurityError": shell_security.ShellSecurityError,
    "HardwareCompareContractError": routes.HardwareCompareContractError,
    "HardwareCompareModelError": model.HardwareCompareModelError,
}


def _load_module(module_name: str, path: Path) -> Any:
    """Load a Python module under a unique ``uad_e15_wp06_st02_*`` sys.modules key."""
    if not module_name.startswith("uad_e15_wp06_st02_"):
        raise ValueError(f"module_name must start with 'uad_e15_wp06_st02_': {module_name!r}")
    if module_name in sys.modules:
        return sys.modules[module_name]
    spec = importlib.util.spec_from_file_location(module_name, path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"unable to load {path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[module_name] = mod
    spec.loader.exec_module(mod)
    return mod


def _sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _store() -> catalog_api.HardwareCatalogStore:
    return catalog_api.HardwareCatalogStore(
        catalog_api.load_fixture(API_FIXTURE_PATH)["catalog"]
    )


def _serve_revision(revision_key_or_id: str) -> dict[str, Any]:
    revision_id = REVISION_IDS.get(revision_key_or_id, revision_key_or_id)
    path = catalog_api.BASE_PATH + "/revisions/" + quote(revision_id, safe="")
    response = catalog_api.serve(
        _store(),
        method="GET",
        path=path,
        context=request_context.RequestContext(
            request_id=REQUEST_ID, plane=request_context.Plane.SHARED_CATALOG
        ),
        principal_kind=boundaries.PrincipalKind.INTERACTIVE_USER,
        scopes={"catalog:read"},
        secret=SECRET,
        now=NOW,
    )
    assert response.http_status == 200
    return copy.deepcopy(response.document)


def _apply_patch(doc: Any, patch_ops: list[dict[str, Any]]) -> Any:
    target = copy.deepcopy(doc)
    for op in patch_ops:
        assert op["op"] == "set"
        node = target
        for key in op["path"][:-1]:
            node = node[key]
        node[op["path"][-1]] = copy.deepcopy(op["value"])
    return target


def _row(comparison: dict[str, Any], name: str) -> dict[str, Any]:
    return next(row for row in comparison["rows"] if row["name"] == name)


def _expand_handles(text: str) -> str:
    rev_a0 = routes.revision_handle(REVISION_IDS["a0"])
    rev_b1 = routes.revision_handle(REVISION_IDS["b1"])
    prd_x100 = browse_routes.product_handle(PRODUCT_IDS["x100"])
    return (
        text.replace("{rev_a0}", rev_a0)
        .replace("{rev_b1}", rev_b1)
        .replace("{prd_x100}", prd_x100)
    )


def _block(text: str, name: str) -> str:
    begin, end = f"<!-- BEGIN {name} -->", f"<!-- END {name} -->"
    assert text.count(begin) == 1 and text.count(end) == 1, name
    return text.split(begin, 1)[1].split(end, 1)[0].strip("\n")


def _extract_section(doc_text: str, heading: str) -> str:
    marker = f"## {heading}"
    assert marker in doc_text, f"missing section {heading!r}"
    tail = doc_text.split(marker, 1)[1]
    next_heading = re.search(r"\n##\s+", tail)
    return tail[: next_heading.start()] if next_heading else tail


def _ast_imported_roots(py_path: Path) -> set[str]:
    tree = ast.parse(py_path.read_text(encoding="utf-8"), filename=str(py_path))
    roots: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                roots.add(alias.name.split(".")[0])
        elif isinstance(node, ast.ImportFrom) and node.module:
            roots.add(node.module.split(".")[0])
    return roots


def _assert_comparison_safe_output(comparison: dict[str, Any], label: str) -> None:
    assert comparison["view_kind"] == "hardware_revision_comparison", label
    assert comparison["collection"] == "hardware_catalog", label
    assert comparison["unit_data"] == "excluded", label
    assert comparison["personal_device"] is False, label
    assert comparison["capabilities"] == {"read_only": True, "actions": []}, label
    assert comparison["summary"]["inferred_differences"] == 0, label
    serialized = json.dumps(comparison).lower()
    for token in FORBIDDEN_OUTPUT_TOKENS:
        assert token not in serialized, f"{label}: leaked token {token!r}"
    catalog_api.assert_no_unit_data(comparison)
    assert shell_security.find_private_keys(comparison) == [], label
    assert shell_security.private_value_kind(serialized) is None, label


def _synthetic_evidence(
    source: str = "synthetic-datasheet",
    *,
    kind: str = "publisher_document",
    rights: str = "synthetic",
    terms: str | None = None,
) -> list[dict[str, Any]]:
    return [
        {
            "kind": kind,
            "source": source,
            "rights": rights,
            "terms": terms,
            "retrieved_at": "2026-01-01T00:00:00Z",
        }
    ]


def build_contract_verification_report() -> dict[str, Any]:
    """Build an offline scoped verification summary without mutating any file."""
    parent_fixture = model.load_fixture(PARENT_FIXTURE_PATH)
    control_case_count = sum(
        len(ctrl["cases"]) if "cases" in ctrl else 1 for ctrl in CONTROLS
    )
    return {
        "work_item": WORK_ITEM_ID,
        "issue": ISSUE_NUMBER,
        "parent_work_item": PARENT_WORK_ITEM_ID,
        "parent_issue": PARENT_ISSUE_NUMBER,
        "sibling_fixture_work_item": SIBLING_WORK_ITEM_ID,
        "sibling_fixture_issue": SIBLING_ISSUE_NUMBER,
        "invariant": INVARIANT_STATEMENT,
        "offline_only": True,
        "live_network_used": False,
        "live_database_used": False,
        "passive_discovery_only": True,
        "operational_approval_granted": False,
        "status_vocabulary": ["unknown", "not_run", "not_supported"],
        "exercised": {
            "st01_comparison_cases": len(CASES),
            "st01_route_cases": len(ROUTE_CASES),
            "st01_query_states": len(QUERY_CASES),
            "st01_boundary_states": len(STATE_CASES),
            "st01_negative_control_groups": len(CONTROLS),
            "st01_negative_control_cases": control_case_count,
            "parent_t01_routes": len(parent_fixture["routes"]),
            "parent_t01_query_states": len(parent_fixture["query_states"]),
            "parent_t01_states": len(parent_fixture["states"]),
            "parent_t01_comparisons": len(parent_fixture["comparisons"]),
        },
        "unexercised_capabilities": [dict(item) for item in UNEXERCISED_CAPABILITIES],
    }


# --- 1. Layout, stdlib/offline hygiene, traceability, and doc/contract sync ---


def test_artifact_layout_synthetic_hygiene_and_traceability() -> None:
    for required_dir in (PARENT_DIR, ST01_FIXTURE_DIR):
        assert required_dir.is_dir(), required_dir
    for required_file in (
        MODEL_PATH,
        ROUTES_PATH,
        PARENT_FIXTURE_PATH,
        PARENT_TEST_PATH,
        API_FIXTURE_PATH,
        ST01_CASES_PATH,
        ST01_CONTROLS_PATH,
        ST01_README_PATH,
        ST01_TEST_PATH,
        CONTRACT_DOC_PATH,
        THREE_COLLECTIONS_PATH,
        PLATFORM_MATRIX_PATH,
        WORK_ITEM_PATH,
        PARENT_WORK_ITEM_PATH,
        ST01_WORK_ITEM_PATH,
    ):
        assert required_file.is_file(), required_file

    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()
    assert not (ST01_FIXTURE_DIR / "__init__.py").exists()
    assert not (ROOT / "db").exists()

    # Check stdlib-only / offline hygiene of parent implementation and ST01 test suite.
    for py_file in (MODEL_PATH, ROUTES_PATH, ST01_TEST_PATH):
        imported = _ast_imported_roots(py_file)
        assert not (imported & FORBIDDEN_RUNTIME_IMPORTS), (
            py_file,
            sorted(imported & FORBIDDEN_RUNTIME_IMPORTS),
        )

    # Own suite may import socket/subprocess only to block them via unittest.mock.patch.object.
    own_text = Path(__file__).read_text(encoding="utf-8")
    assert "unittest.mock" in own_text

    # Verify synthetic markers and absence of secret material across all fixtures/docs.
    for data in (CASES_DATA, CONTROLS_DATA):
        assert data["issue"] == SIBLING_ISSUE_NUMBER
        assert data["work_item"] == SIBLING_WORK_ITEM_ID
        assert data["parent_work_item"] == PARENT_WORK_ITEM_ID
        assert data["synthetic"] is True
        assert data["synthetic_only"] is True
        assert data["contains_real_pii_or_serials"] is False

    for text_path in (
        ST01_CASES_PATH,
        ST01_CONTROLS_PATH,
        ST01_README_PATH,
        PARENT_FIXTURE_PATH,
        API_FIXTURE_PATH,
    ):
        raw = text_path.read_text(encoding="utf-8")
        for pat in SECRET_PATTERNS:
            assert not pat.search(raw), f"secret-like pattern matched in {text_path}"

    # Verify work-item and contract traceability.
    st02_doc = WORK_ITEM_PATH.read_text(encoding="utf-8")
    assert "UAD-E15-WP06-T01-ST02" in st02_doc
    assert "No inferred performance/spec difference for missing values" in st02_doc
    assert "display units, verified and disputed values" in st02_doc

    three_collections = THREE_COLLECTIONS_PATH.read_text(encoding="utf-8")
    assert "user_data" in three_collections
    assert "hardware_catalog" in three_collections
    assert "software_catalog" in three_collections

    contract_doc = CONTRACT_DOC_PATH.read_text(encoding="utf-8")
    parent_fixture = model.load_fixture(PARENT_FIXTURE_PATH)
    assert parent_fixture["synthetic"] is True
    assert _block(contract_doc, "ROUTE TABLE") == routes.render_route_table()
    assert _block(contract_doc, "CASE TABLE") == model.render_case_table(parent_fixture)

    # Verify sibling ST01 suite loads cleanly under an isolated uad_e15_wp06_st02_* key.
    st01_mod = _load_module("uad_e15_wp06_st02_sibling_st01", ST01_TEST_PATH)
    assert st01_mod.CASES_DATA["issue"] == SIBLING_ISSUE_NUMBER
    assert st01_mod.CONTROLS_DATA["issue"] == SIBLING_ISSUE_NUMBER


# --- 2. Positive cases: ST01 fixtures + parent T01 fixtures (strictly offline) ---


@pytest.mark.parametrize("case", CASES, ids=[c["id"] for c in CASES])
def test_st01_golden_comparison_cases_offline(case: dict[str, Any]) -> None:
    with (
        unittest.mock.patch.object(
            socket, "create_connection", side_effect=AssertionError("no network allowed")
        ),
        unittest.mock.patch.object(
            subprocess, "run", side_effect=AssertionError("no subprocess allowed")
        ),
    ):
        left_doc = _serve_revision(case["left"])
        right_doc = _serve_revision(case["right"])
        if case["kind"] == "synthetic_overlay":
            left_doc["revision"]["specifications"] = copy.deepcopy(case["left_specs"])
            right_doc["revision"]["specifications"] = copy.deepcopy(case["right_specs"])

        comparison = model.build_revision_comparison(
            left_doc, right_doc, view=case.get("view", "all")
        )

    _assert_comparison_safe_output(comparison, case["id"])

    expected = case["expected"]
    assert comparison["state"] == expected["state"], case["id"]
    assert comparison["view"] == case.get("view", "all"), case["id"]
    if "same_product" in expected:
        assert comparison["same_product"] is expected["same_product"], case["id"]
    if "right_resolved" in expected:
        assert comparison["right"]["resolved"] is expected["right_resolved"], case["id"]
    if "right_label" in expected:
        assert comparison["right"]["label"] is expected["right_label"], case["id"]
        assert comparison["right"]["caveat"], case["id"]
    if "displayed_row_names" in expected:
        assert [row["name"] for row in comparison["rows"]] == expected[
            "displayed_row_names"
        ], case["id"]

    summary_keys = (
        "total_specs",
        "displayed_specs",
        "comparable",
        "equivalent",
        "different",
        "unknown",
        "unit_mismatch",
        "disputed",
        "verified_cells",
        "unverified_cells",
        "disputed_cells",
        "unknown_cells",
        "has_unresolved_revision",
        "inferred_differences",
    )
    for key in summary_keys:
        if key in expected:
            assert comparison["summary"][key] == expected[key], (case["id"], key)

    for row in comparison["rows"]:
        if row["comparison_status"] in {"unknown", "unit_mismatch", "disputed"}:
            assert row["comparable"] is False, (case["id"], row["name"])
            assert row["difference_inferred"] is False, (case["id"], row["name"])
            assert row["delta"] is None, (case["id"], row["name"])
            assert row["delta_unit"] is None, (case["id"], row["name"])
            assert row["delta_display"] is None, (case["id"], row["name"])

    for spec_name, row_expected in expected.get("rows", {}).items():
        row = _row(comparison, spec_name)
        for key in (
            "comparison_status",
            "comparable",
            "difference_inferred",
            "equivalent",
            "unit_converted",
            "unit_mismatch",
            "has_unverified",
            "delta",
            "delta_unit",
            "delta_display",
            "missing_sides",
            "disputed_sides",
        ):
            if key in row_expected:
                assert row[key] == row_expected[key], (case["id"], spec_name, key)
        for side in ("left", "right"):
            for attr in ("display", "verification_status"):
                key = f"{side}_{attr}"
                if key in row_expected:
                    assert row[side][attr] == row_expected[key], (case["id"], spec_name, key)
            for bool_attr in ("present", "recorded_unknown"):
                key = f"{side}_{bool_attr}"
                if key in row_expected:
                    assert row[side][bool_attr] is row_expected[key], (
                        case["id"],
                        spec_name,
                        key,
                    )
        if "caveat_contains" in row_expected:
            assert row_expected["caveat_contains"] in (row["caveat"] or ""), (
                case["id"],
                spec_name,
            )
        if "left_evidence_count" in row_expected:
            assert len(row["left"]["evidence"]) == row_expected["left_evidence_count"], (
                case["id"],
                spec_name,
            )
        if "left_claim_displays" in row_expected:
            assert row["left"]["value"] is None, (case["id"], spec_name)
            assert [c["display"] for c in row["left"]["claims"]] == row_expected[
                "left_claim_displays"
            ], (case["id"], spec_name)
            assert all(c["evidence"] for c in row["left"]["claims"]), (case["id"], spec_name)


def test_st01_route_query_boundary_states_and_a11y() -> None:
    for case in ROUTE_CASES:
        match = routes.match_compare_route(case["path"])
        expected = case["expected"]
        if expected["match"] is False:
            assert match is None, case["id"]
        else:
            assert match is not None, case["id"]
            assert match.route.name == expected["route"], case["id"]
            assert routes.assert_shared_plane(match.route, None) is None

    for case in QUERY_CASES:
        query = _expand_handles(case["query"])
        parsed = routes.parse_compare_query(query)
        canonical = _expand_handles(case["expected"]["canonical"])
        assert routes.build_compare_query(**parsed) == canonical, case["id"]

    for case in STATE_CASES:
        state = model.compare_state(
            http_status=case.get("http_status"),
            document=case.get("document"),
            elapsed_ms=case.get("elapsed_ms", 0),
        )
        expected = case["expected"]
        assert state["status"] == expected["status"], case["id"]
        assert state["aria_busy"] is expected["aria_busy"], case["id"]
        assert state["aria"]["aria_live"] == expected["politeness"], case["id"]
        assert state["aria"]["aria_atomic"] is True, case["id"]
        if "code" in expected:
            assert state["code"] == expected["code"], case["id"]
        if "retryable" in expected:
            assert state["retryable"] is expected["retryable"], case["id"]

    rev_a0 = routes.revision_handle(REVISION_IDS["a0"])
    rev_b1 = routes.revision_handle(REVISION_IDS["b1"])
    assert routes.REVISION_HANDLE_PATTERN.fullmatch(rev_a0)
    assert rev_a0 == browse_routes.revision_handle(REVISION_IDS["a0"])
    assert rev_a0 != rev_b1
    assert REVISION_IDS["a0"] not in rev_a0
    assert shell_security.private_value_kind(rev_a0) is None

    a11y = model.a11y_contract()
    assert a11y["page_heading"]["id"] == "hardware-compare-heading"
    assert a11y["skip_link"]["first_focusable"] is True
    assert a11y["target_size_px"] == 44
    assert a11y["non_color_only"] is True
    assert {"1.3.1", "1.4.3", "2.1.1", "2.4.1", "4.1.3"} <= set(a11y["wcag_criteria"])


def test_parent_t01_fixture_cases_routes_queries_states_and_comparisons() -> None:
    parent_fixture = model.load_fixture(PARENT_FIXTURE_PATH)

    for case in parent_fixture["routes"]:
        expected = case["expected"]
        try:
            match = routes.match_compare_route(case["path"])
        except shell_security.ShellSecurityError as exc:
            assert expected.get("error") == "private_value_in_url", case["id"]
            assert exc.code == "private_value_in_url", case["id"]
        except routes.HardwareCompareContractError:
            assert expected.get("error") == "contract", case["id"]
        else:
            if expected.get("match") is False:
                assert match is None, case["id"]
            else:
                assert match is not None and match.route.name == expected["route"], case["id"]

    for case in parent_fixture["query_states"]:
        query = _expand_handles(case["query"])
        expected = case["expected"]
        if expected.get("valid"):
            parsed = routes.parse_compare_query(query)
            assert routes.build_compare_query(**parsed) == _expand_handles(
                expected["canonical"]
            ), case["id"]
        else:
            try:
                routes.parse_compare_query(query)
            except shell_security.ShellSecurityError:
                assert expected["error"] == "private_value_in_url", case["id"]
            except routes.HardwareCompareContractError:
                assert expected["error"] == "contract", case["id"]
            else:
                raise AssertionError(f"{case['id']}: expected query rejection")

    for case in parent_fixture["states"]:
        state = model.compare_state(
            http_status=case.get("http_status"),
            document=case.get("document"),
            elapsed_ms=case.get("elapsed_ms", 0),
        )
        expected = case["expected"]
        assert state["status"] == expected["status"], case["id"]
        if "code" in expected:
            assert state["code"] == expected["code"], case["id"]
        if "retryable" in expected:
            assert state["retryable"] is expected["retryable"], case["id"]

    for case in parent_fixture["comparisons"]:
        left_doc = _serve_revision(parent_fixture[case["left"]])
        right_doc = _serve_revision(parent_fixture[case["right"]])
        if case["kind"] == "synthetic_overlay":
            left_doc["revision"]["specifications"] = copy.deepcopy(case["left_specs"])
            right_doc["revision"]["specifications"] = copy.deepcopy(case["right_specs"])
        comparison = model.build_revision_comparison(
            left_doc, right_doc, view=case.get("view", "all")
        )
        _assert_comparison_safe_output(comparison, case["id"])
        expected = case["expected"]
        assert comparison["state"] == expected["state"], case["id"]
        for key, value in expected.items():
            if key == "state":
                continue
            if key == "same_product":
                assert comparison[key] == value, (case["id"], key)
            else:
                assert comparison["summary"][key] == value, (case["id"], key)


# --- 3. Package-specific invariants ---


def test_invariant_no_inferred_difference_for_missing_absent_and_unresolved() -> None:
    left_doc = _serve_revision("a0")
    right_doc = _serve_revision("b1")

    # Recorded unknown vs absent vs present vs dual-missing.
    left_doc["revision"]["specifications"] = [
        {
            "name": "tdp",
            "value": None,
            "unit": "W",
            "value_status": "unknown",
            "present": True,
            "evidence": _synthetic_evidence("synthetic-datasheet-a0"),
        },
        {
            "name": "cores",
            "value": None,
            "unit": "count",
            "value_status": "unknown",
            "present": False,
            "evidence": [],
        },
        {
            "name": "max_frequency",
            "value": 3,
            "unit": "GHz",
            "value_status": "published",
            "present": True,
            "evidence": _synthetic_evidence("synthetic-datasheet-a0"),
        },
    ]
    right_doc["revision"]["specifications"] = [
        {
            "name": "tdp",
            "value": 65,
            "unit": "W",
            "value_status": "published",
            "present": True,
            "evidence": _synthetic_evidence("synthetic-datasheet-b1"),
        },
        {
            "name": "cores",
            "value": None,
            "unit": "count",
            "value_status": "unknown",
            "present": False,
            "evidence": [],
        },
        {
            "name": "cache_l3",
            "value": 16,
            "unit": "MiB",
            "value_status": "published",
            "present": True,
            "evidence": _synthetic_evidence("synthetic-datasheet-b1"),
        },
    ]

    comparison = model.build_revision_comparison(left_doc, right_doc)
    _assert_comparison_safe_output(comparison, "missing-absent-recorded-unknown")
    assert comparison["summary"]["total_specs"] == 4
    assert comparison["summary"]["unknown"] == 4
    assert comparison["summary"]["comparable"] == 0
    assert comparison["summary"]["inferred_differences"] == 0

    tdp = _row(comparison, "tdp")
    assert tdp["comparison_status"] == "unknown"
    assert tdp["missing_sides"] == ["left"]
    assert tdp["left"]["recorded_unknown"] is True
    assert tdp["left"]["present"] is True
    assert tdp["left"]["display"] == "unknown"
    assert len(tdp["left"]["evidence"]) == 1
    assert tdp["delta"] is None
    assert tdp["difference_inferred"] is False

    max_freq = _row(comparison, "max_frequency")
    assert max_freq["comparison_status"] == "unknown"
    assert max_freq["missing_sides"] == ["right"]
    assert max_freq["right"]["present"] is False
    assert max_freq["right"]["recorded_unknown"] is False
    assert max_freq["right"]["evidence"] == []
    assert max_freq["delta"] is None

    cache_l3 = _row(comparison, "cache_l3")
    assert cache_l3["missing_sides"] == ["left"]
    assert cache_l3["left"]["present"] is False

    cores = _row(comparison, "cores")
    assert cores["missing_sides"] == ["left", "right"]
    assert cores["delta"] is None

    # Unresolved revision keeps label=None, resolved=False, caveat, and zero inferred diffs.
    unresolved = model.build_revision_comparison(
        _serve_revision("a0"), _serve_revision("unresolved")
    )
    _assert_comparison_safe_output(unresolved, "unresolved-revision")
    assert unresolved["right"]["resolved"] is False
    assert unresolved["right"]["label"] is None
    assert unresolved["right"]["caveat"]
    assert unresolved["summary"]["has_unresolved_revision"] is True
    assert unresolved["summary"]["unknown"] == 9
    assert unresolved["summary"]["comparable"] == 0

    # Cross-product separation: Model Y200 product-level specs never leak onto Y200/a0.
    cross = model.build_revision_comparison(_serve_revision("a0"), _serve_revision("y200_a0"))
    _assert_comparison_safe_output(cross, "cross-product")
    assert cross["same_product"] is False
    assert _row(cross, "memory_size")["right"]["has_value"] is False
    assert _row(cross, "compute_units")["right"]["has_value"] is False


def test_invariant_display_units_decimal_normalization_and_mismatch_refusal() -> None:
    left_doc = _serve_revision("a0")
    right_doc = _serve_revision("b1")
    left_doc["revision"]["specifications"] = [
        {
            "name": "max_frequency",
            "value": 1.5,
            "unit": "GHz",
            "value_status": "published",
            "present": True,
            "evidence": _synthetic_evidence("synthetic-datasheet-a0"),
        },
        {
            "name": "memory_size",
            "value": 2.5,
            "unit": "GiB",
            "value_status": "published",
            "present": True,
            "evidence": _synthetic_evidence("synthetic-datasheet-a0"),
        },
        {
            "name": "cache_l3",
            "value": 1,
            "unit": "GB",
            "value_status": "published",
            "present": True,
            "evidence": _synthetic_evidence("synthetic-datasheet-a0"),
        },
        {
            "name": "tdp",
            "value": 65,
            "unit": "Hz",
            "value_status": "published",
            "present": True,
            "evidence": _synthetic_evidence("synthetic-datasheet-a0"),
        },
        {
            "name": "cache_l2",
            "value": 4,
            "unit": "bogomips",
            "value_status": "published",
            "present": True,
            "evidence": _synthetic_evidence("synthetic-datasheet-a0"),
        },
    ]
    right_doc["revision"]["specifications"] = [
        {
            "name": "max_frequency",
            "value": 1500,
            "unit": "MHz",
            "value_status": "measured",
            "present": True,
            "evidence": _synthetic_evidence("synthetic-lab-b1", kind="measurement"),
        },
        {
            "name": "memory_size",
            "value": 2560,
            "unit": "MiB",
            "value_status": "published",
            "present": True,
            "evidence": _synthetic_evidence("synthetic-datasheet-b1"),
        },
        {
            "name": "cache_l3",
            "value": 1,
            "unit": "GiB",
            "value_status": "published",
            "present": True,
            "evidence": _synthetic_evidence("synthetic-datasheet-b1"),
        },
        {
            "name": "tdp",
            "value": 95,
            "unit": "Hz",
            "value_status": "published",
            "present": True,
            "evidence": _synthetic_evidence("synthetic-datasheet-b1"),
        },
        {
            "name": "cache_l2",
            "value": 4,
            "unit": "bogomips",
            "value_status": "published",
            "present": True,
            "evidence": _synthetic_evidence("synthetic-datasheet-b1"),
        },
    ]

    comparison = model.build_revision_comparison(left_doc, right_doc)
    _assert_comparison_safe_output(comparison, "units-and-mismatch")

    max_freq = _row(comparison, "max_frequency")
    assert max_freq["comparison_status"] == "equivalent"
    assert max_freq["unit_converted"] is True
    assert max_freq["delta"] == 0
    assert max_freq["delta_unit"] == "Hz"
    assert max_freq["left"]["display"] == "1.5 GHz"
    assert max_freq["right"]["display"] == "1500 MHz"

    mem = _row(comparison, "memory_size")
    assert mem["comparison_status"] == "equivalent"
    assert mem["delta"] == 0
    assert mem["delta_unit"] == "byte"
    assert mem["left"]["display"] == "2.5 GiB"
    assert mem["right"]["display"] == "2560 MiB"

    # SI (1 GB = 10^9 B) vs IEC (1 GiB = 2^30 B) remain distinct.
    l3 = _row(comparison, "cache_l3")
    assert l3["comparison_status"] == "different"
    assert l3["delta"] == 73741824
    assert l3["delta_unit"] == "byte"
    assert l3["delta_display"] == "+73741824 byte"
    assert l3["left"]["display"] == "1 GB"
    assert l3["right"]["display"] == "1 GiB"

    # Canonical EXPECTED_SPEC_UNITS disagreement (tdp in Hz) refuses numeric comparison.
    tdp = _row(comparison, "tdp")
    assert tdp["comparison_status"] == "unit_mismatch"
    assert tdp["comparable"] is False
    assert tdp["unit_mismatch"] is True
    assert tdp["delta"] is None
    assert tdp["difference_inferred"] is False
    assert tdp["left"]["display"] == "65 Hz"
    assert tdp["right"]["display"] == "95 Hz"

    # Unrecognized unit (bogomips) refuses numeric comparison even if same string on both sides.
    l2 = _row(comparison, "cache_l2")
    assert l2["comparison_status"] == "unit_mismatch"
    assert l2["comparable"] is False
    assert l2["delta"] is None


def test_invariant_verified_unverified_disputed_and_view_filtering() -> None:
    left_doc = _serve_revision("a0")
    right_doc = _serve_revision("b1")
    left_doc["revision"]["specifications"] = [
        {
            "name": "base_frequency",
            "claims": [
                {
                    "value": 2.4,
                    "unit": "GHz",
                    "value_status": "published",
                    "evidence": _synthetic_evidence("synthetic-datasheet-a0"),
                },
                {
                    "value": 2400,
                    "unit": "MHz",
                    "value_status": "unverified",
                    "evidence": _synthetic_evidence("synthetic-community-a0"),
                },
            ],
        },
        {
            "name": "cores",
            "claims": [
                {
                    "value": 8,
                    "unit": "count",
                    "value_status": "published",
                    "evidence": _synthetic_evidence("synthetic-datasheet-a0"),
                },
                {
                    "value": 10,
                    "unit": "count",
                    "value_status": "measured",
                    "evidence": _synthetic_evidence(
                        "synthetic-lab-a0", kind="measurement", rights="cleared", terms="CC-BY-4.0"
                    ),
                },
            ],
        },
        {
            "name": "tdp",
            "value": 65,
            "unit": "W",
            "value_status": "published",
            "present": True,
            "evidence": _synthetic_evidence("synthetic-datasheet-a0"),
        },
    ]
    right_doc["revision"]["specifications"] = [
        {
            "name": "base_frequency",
            "value": 2400,
            "unit": "MHz",
            "value_status": "published",
            "present": True,
            "evidence": _synthetic_evidence("synthetic-datasheet-b1"),
        },
        {
            "name": "cores",
            "claims": [
                {
                    "value": 12,
                    "unit": "count",
                    "value_status": "published",
                    "evidence": _synthetic_evidence("synthetic-datasheet-b1"),
                },
                {
                    "value": 16,
                    "unit": "count",
                    "value_status": "measured",
                    "evidence": _synthetic_evidence("synthetic-lab-b1", kind="measurement"),
                },
            ],
        },
        {
            "name": "tdp",
            "value": 95,
            "unit": "W",
            "value_status": "unverified",
            "present": True,
            "evidence": _synthetic_evidence("synthetic-community-b1"),
        },
    ]

    full = model.build_revision_comparison(left_doc, right_doc, view="all")
    _assert_comparison_safe_output(full, "verified-unverified-disputed")

    # Agreeing multi-claim with one unverified claim propagates unverified status without coercion.
    base_freq = _row(full, "base_frequency")
    assert base_freq["comparison_status"] == "equivalent"
    assert base_freq["comparable"] is True
    assert base_freq["has_unverified"] is True
    assert base_freq["left"]["verification_status"] == "unverified"
    assert base_freq["right"]["verification_status"] == "verified"
    assert len(base_freq["left"]["evidence"]) == 2
    assert "provisional" in (base_freq["caveat"] or "")

    # Dual-side disputed claims preserve both sides' claims & evidence without coercion.
    cores = _row(full, "cores")
    assert cores["comparison_status"] == "disputed"
    assert cores["comparable"] is False
    assert cores["difference_inferred"] is False
    assert cores["delta"] is None
    assert cores["disputed_sides"] == ["left", "right"]
    assert [c["display"] for c in cores["left"]["claims"]] == ["8 count", "10 count"]
    assert [c["display"] for c in cores["right"]["claims"]] == ["12 count", "16 count"]
    assert cores["left"]["display"] == "disputed: 8 count vs 10 count"
    assert cores["right"]["display"] == "disputed: 12 count vs 16 count"

    # Right-side unverified difference preserves delta and provisional caveat.
    tdp = _row(full, "tdp")
    assert tdp["comparison_status"] == "different"
    assert tdp["delta"] == 30
    assert tdp["has_unverified"] is True
    assert tdp["right"]["verification_status"] == "unverified"
    assert "provisional" in (tdp["caveat"] or "")

    # View filters preserve total_specs & summary counts while narrowing rows/tab_order.
    diffs = model.build_revision_comparison(left_doc, right_doc, view="differences")
    assert diffs["state"] == "ready"
    assert [r["name"] for r in diffs["rows"]] == ["tdp"]
    assert [item["name"] for item in diffs["tab_order"][2:]] == ["tdp"]
    assert diffs["summary"]["total_specs"] == 3
    assert diffs["summary"]["displayed_specs"] == 1
    assert diffs["summary"]["disputed"] == 1

    disputed = model.build_revision_comparison(left_doc, right_doc, view="disputed")
    assert disputed["state"] == "ready"
    assert [r["name"] for r in disputed["rows"]] == ["cores"]
    assert disputed["summary"]["displayed_specs"] == 1


# --- 4. Negative controls (ST01 + additional fail-closed boundary checks) ---


def _leak_cases() -> list[dict[str, Any]]:
    ctrl = next(c for c in CONTROLS if c["control_id"] == "NC-CMP-001-UNIT-AND-PRIVACY-LEAKS")
    return ctrl["cases"]


@pytest.mark.parametrize("case", _leak_cases(), ids=[c["case_id"] for c in _leak_cases()])
def test_st01_negative_control_unit_and_privacy_leaks(case: dict[str, Any]) -> None:
    left_doc = _serve_revision("a0")
    right_doc = _serve_revision("b1")
    if case["side"] == "left":
        left_doc = _apply_patch(left_doc, case["patch"])
    else:
        right_doc = _apply_patch(right_doc, case["patch"])

    exc_type = EXCEPTION_TYPES[case["expected_exception"]]
    with pytest.raises(exc_type) as exc_info:
        model.build_revision_comparison(left_doc, right_doc)
    if "expected_error_substring" in case:
        assert case["expected_error_substring"] in str(exc_info.value).lower()
    if "expected_code" in case:
        assert getattr(exc_info.value, "code", None) == case["expected_code"]


def test_st01_negative_control_shared_plane_tenant_rejection() -> None:
    ctrl = next(
        c for c in CONTROLS if c["control_id"] == "NC-CMP-002-SHARED-PLANE-TENANT-REJECTION"
    )
    for route in routes.ROUTE_SPECS:
        with pytest.raises(shell_security.ShellSecurityError) as exc_info:
            routes.assert_shared_plane(route, ctrl["tenant_id"])
        assert exc_info.value.code == ctrl["expected_code"]


def _route_rejection_cases() -> list[dict[str, Any]]:
    ctrl = next(c for c in CONTROLS if c["control_id"] == "NC-CMP-003-ROUTE-REJECTIONS")
    return ctrl["cases"]


@pytest.mark.parametrize(
    "case", _route_rejection_cases(), ids=[c["case_id"] for c in _route_rejection_cases()]
)
def test_st01_negative_control_route_rejections(case: dict[str, Any]) -> None:
    exc_type = EXCEPTION_TYPES[case["expected_exception"]]
    with pytest.raises(exc_type) as exc_info:
        routes.match_compare_route(case["path"])
    if "expected_code" in case:
        assert getattr(exc_info.value, "code", None) == case["expected_code"]


def _query_rejection_cases() -> list[dict[str, Any]]:
    ctrl = next(c for c in CONTROLS if c["control_id"] == "NC-CMP-004-QUERY-STATE-REJECTIONS")
    return ctrl["cases"]


@pytest.mark.parametrize(
    "case", _query_rejection_cases(), ids=[c["case_id"] for c in _query_rejection_cases()]
)
def test_st01_negative_control_query_rejections(case: dict[str, Any]) -> None:
    query = _expand_handles(case["query"])
    exc_type = EXCEPTION_TYPES[case["expected_exception"]]
    with pytest.raises(exc_type) as exc_info:
        routes.parse_compare_query(query)
    if "expected_code" in case:
        assert getattr(exc_info.value, "code", None) == case["expected_code"]


def _model_error_cases() -> list[dict[str, Any]]:
    cases: list[dict[str, Any]] = []
    for cid in (
        "NC-CMP-005-REVISION-SCOPING-AND-METADATA",
        "NC-CMP-006-SPEC-EVIDENCE-AND-VALUE-VALIDATION",
    ):
        ctrl = next(c for c in CONTROLS if c["control_id"] == cid)
        cases.extend(ctrl["cases"])
    return cases


@pytest.mark.parametrize(
    "case", _model_error_cases(), ids=[c["case_id"] for c in _model_error_cases()]
)
def test_st01_negative_control_model_validation(case: dict[str, Any]) -> None:
    left_doc = _serve_revision(case["left"])
    right_doc = _serve_revision(case["right"])
    if "patch" in case:
        if case["side"] == "left":
            left_doc = _apply_patch(left_doc, case["patch"])
        else:
            right_doc = _apply_patch(right_doc, case["patch"])
    if "specs_override" in case:
        target = left_doc if case["side"] == "left" else right_doc
        target["revision"]["specifications"] = copy.deepcopy(case["specs_override"])

    exc_type = EXCEPTION_TYPES[case["expected_exception"]]
    with pytest.raises(exc_type) as exc_info:
        model.build_revision_comparison(left_doc, right_doc, view=case.get("view", "all"))
    assert case["expected_error_substring"] in str(exc_info.value).lower()


def test_st01_negative_control_fixture_and_state_guards() -> None:
    ctrl = next(c for c in CONTROLS if c["control_id"] == "NC-CMP-007-FIXTURE-AND-STATE-GUARDS")
    for case in ctrl["cases"]:
        exc_type = EXCEPTION_TYPES[case["expected_exception"]]
        if case["kind"] == "load_fixture":
            with tempfile.TemporaryDirectory() as directory:
                path = Path(directory) / "fixture.json"
                path.write_text(json.dumps(case["payload"]), encoding="utf-8")
                with pytest.raises(exc_type):
                    model.load_fixture(path)
        elif case["kind"] == "compare_state":
            with pytest.raises(exc_type):
                model.compare_state(http_status=case["http_status"])
        else:
            raise AssertionError(f"unexpected guard kind: {case['kind']!r}")


def test_additional_fail_closed_route_query_model_and_loader_negative_controls() -> None:
    rev_a0 = routes.revision_handle(REVISION_IDS["a0"])
    rev_b1 = routes.revision_handle(REVISION_IDS["b1"])

    # build_compare_query rejections
    for kwargs in (
        {"view": "differences"},
        {"left": rev_a0},
        {"right": rev_b1},
        {"left": rev_a0, "right": rev_a0},
        {"left": rev_a0, "right": rev_b1, "view": "invalid"},
        {"left": "prd_0123456789abcdef", "right": rev_b1},
    ):
        with pytest.raises(routes.HardwareCompareContractError):
            routes.build_compare_query(**kwargs)

    with pytest.raises(shell_security.ShellSecurityError):
        routes.build_compare_query(left=SYNTHETIC_TENANT_ID, right=rev_b1)

    # match_compare_route malformed inputs
    for bad_path in (
        "https://example.invalid/catalog/hardware/compare",
        "/catalog/hardware/compare#frag",
        "/catalog/hardware/compare with space",
    ):
        with pytest.raises(routes.HardwareCompareContractError):
            routes.match_compare_route(bad_path)

    # parse_compare_query length, type, and private key edge cases
    with pytest.raises(routes.HardwareCompareContractError):
        routes.parse_compare_query(123)  # type: ignore[arg-type]
    oversized = "left=" + ("a" * (routes.MAX_QUERY_VALUE_LENGTH + 1)) + f"&right={rev_b1}"
    with pytest.raises(routes.HardwareCompareContractError):
        routes.parse_compare_query(oversized)
    with pytest.raises(shell_security.ShellSecurityError):
        routes.parse_compare_query("hostname=synthetic-host")

    # Non-finite float, empty claims, invalid verification_status, recorded_unknown without evidence
    base_left = _serve_revision("a0")
    base_right = _serve_revision("b1")

    for bad_num in (math.nan, math.inf, -math.inf):
        doc = copy.deepcopy(base_left)
        doc["revision"]["specifications"] = [
            {
                "name": "tdp",
                "value": bad_num,
                "unit": "W",
                "value_status": "published",
                "present": True,
                "evidence": _synthetic_evidence(),
            }
        ]
        with pytest.raises(model.HardwareCompareModelError):
            model.build_revision_comparison(doc, base_right)

    recorded_no_evidence = copy.deepcopy(base_left)
    recorded_no_evidence["revision"]["specifications"] = [
        {
            "name": "tdp",
            "value": None,
            "unit": "W",
            "value_status": "unknown",
            "present": True,
            "evidence": [],
        }
    ]
    with pytest.raises(model.HardwareCompareModelError):
        model.build_revision_comparison(recorded_no_evidence, base_right)

    empty_claims = copy.deepcopy(base_left)
    empty_claims["revision"]["specifications"] = [{"name": "cores", "claims": []}]
    with pytest.raises(model.HardwareCompareModelError):
        model.build_revision_comparison(empty_claims, base_right)

    bad_verif = copy.deepcopy(base_left)
    bad_verif["revision"]["specifications"] = [
        {
            "name": "tdp",
            "value": 65,
            "unit": "W",
            "value_status": "published",
            "verification_status": "unknown",
            "present": True,
            "evidence": _synthetic_evidence(),
        }
    ]
    with pytest.raises(model.HardwareCompareModelError):
        model.build_revision_comparison(bad_verif, base_right)

    # load_fixture negative controls: missing file, invalid JSON, wrong keys, non-E13 api_fixture, duplicate ids
    with tempfile.TemporaryDirectory() as directory:
        tmp = Path(directory)
        with pytest.raises(model.HardwareCompareModelError):
            model.load_fixture(tmp / "missing.json")
        bad_json = tmp / "bad.json"
        bad_json.write_text("{not-json", encoding="utf-8")
        with pytest.raises(model.HardwareCompareModelError):
            model.load_fixture(bad_json)

        valid_payload = json.loads(PARENT_FIXTURE_PATH.read_text(encoding="utf-8"))
        bad_api = copy.deepcopy(valid_payload)
        bad_api["api_fixture"] = "other/path/fixtures.json"
        bad_api_path = tmp / "bad_api.json"
        bad_api_path.write_text(json.dumps(bad_api), encoding="utf-8")
        with pytest.raises(model.HardwareCompareModelError):
            model.load_fixture(bad_api_path)

        dup_ids = copy.deepcopy(valid_payload)
        dup_ids["routes"].append(copy.deepcopy(dup_ids["routes"][0]))
        dup_ids_path = tmp / "dup_ids.json"
        dup_ids_path.write_text(json.dumps(dup_ids), encoding="utf-8")
        with pytest.raises(model.HardwareCompareModelError):
            model.load_fixture(dup_ids_path)


# --- 5. Unexercised capabilities & no-mutation verification ---


def test_scoped_verification_report_unexercised_capabilities_and_no_mutations() -> None:
    watched_files = (
        CONTRACT_DOC_PATH,
        ST01_CASES_PATH,
        ST01_CONTROLS_PATH,
        PARENT_FIXTURE_PATH,
        API_FIXTURE_PATH,
        PLATFORM_MATRIX_PATH,
    )
    before_digests = {path: _sha256_file(path) for path in watched_files}

    report = build_contract_verification_report()
    assert report["work_item"] == WORK_ITEM_ID
    assert report["issue"] == ISSUE_NUMBER
    assert report["parent_work_item"] == PARENT_WORK_ITEM_ID
    assert report["parent_issue"] == PARENT_ISSUE_NUMBER
    assert report["sibling_fixture_work_item"] == SIBLING_WORK_ITEM_ID
    assert report["sibling_fixture_issue"] == SIBLING_ISSUE_NUMBER
    assert report["invariant"] == INVARIANT_STATEMENT
    assert report["offline_only"] is True
    assert report["live_network_used"] is False
    assert report["live_database_used"] is False
    assert report["passive_discovery_only"] is True
    assert report["operational_approval_granted"] is False
    assert report["status_vocabulary"] == ["unknown", "not_run", "not_supported"]

    assert report["exercised"] == {
        "st01_comparison_cases": 10,
        "st01_route_cases": 3,
        "st01_query_states": 5,
        "st01_boundary_states": 10,
        "st01_negative_control_groups": 7,
        "st01_negative_control_cases": 48,
        "parent_t01_routes": 6,
        "parent_t01_query_states": 15,
        "parent_t01_states": 8,
        "parent_t01_comparisons": 4,
    }

    contract_doc = CONTRACT_DOC_PATH.read_text(encoding="utf-8")
    deferred_section = _extract_section(contract_doc, "10. Deferred").lower()
    unexercised = report["unexercised_capabilities"]
    assert len(unexercised) == len(UNEXERCISED_CAPABILITIES)
    assert len({item["id"] for item in unexercised}) == len(unexercised)
    for item in unexercised:
        assert item["id"]
        assert item["capability"]
        assert item["status"] in {"not_run", "not_supported"}
        assert item["reason"]
        assert item["contract_deferred_keyword"] in deferred_section

    matrix = json.loads(PLATFORM_MATRIX_PATH.read_text(encoding="utf-8"))
    assert "not-yet-verified" in matrix["statuses"]
    assert all(entry["status"] == "not-yet-verified" for entry in matrix["platforms"])

    # Confirm zero mutations to docs, fixtures, receipts, or platform matrix.
    after_digests = {path: _sha256_file(path) for path in watched_files}
    assert after_digests == before_digests
