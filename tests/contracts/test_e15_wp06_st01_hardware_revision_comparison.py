"""Offline contract tests for UAD-E15-WP06-T01-ST01 (#1119).

Exercises every synthetic case and negative control at
``tests/fixtures/uad/e15/hardware/compare/`` against the parent T01 modules
(``apps/dashboard/hardware/compare/e15_wp06_compare_two_catalog_hardware_revisions_with_scop_model.py``
and ``e15_wp06_compare_two_catalog_hardware_revisions_with_scop_routes.py``) and
the E13-09 hardware catalog API fixture, covering:
  - Golden known comparisons (positive/negative deltas, Decimal unit scaling)
  - Missing and unknown values (recorded unknown, absent, dual-missing,
    unresolved revision, cross-product separation, zero inferred differences)
  - Equivalent normalized values across compatible display units
  - Unit mismatch refusal (incompatible dimensions, unrecognized units,
    canonical spec unit disagreement)
  - Verified, unverified, and disputed claims preserved without coercion
  - URL-safe shared-plane routing, opaque handles, boundary states, and WCAG 2.2 AA
  - Fail-closed negative controls for leaks, routes, queries, scoping, and specs

Python 3.12+ stdlib only, 100% offline, synthetic data only.
"""

from __future__ import annotations

import copy
import json
from pathlib import Path
import sys
import tempfile
from typing import Any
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

FIXTURE_DIR = ROOT / "tests" / "fixtures" / "uad" / "e15" / "hardware" / "compare"
CASES_PATH = FIXTURE_DIR / "cases.json"
CONTROLS_PATH = FIXTURE_DIR / "negative-controls.json"
README_PATH = FIXTURE_DIR / "README.md"
API_FIXTURE_PATH = ROOT / "services" / "api" / "catalog" / "hardware" / "fixtures.json"
PARENT_FIXTURE_PATH = ROOT / "apps" / "dashboard" / "hardware" / "compare" / "fixtures.json"
CONTRACT_DOC_PATH = ROOT / "docs" / "architecture" / "contracts" / "e15-06-hardware-compare.md"

SECRET = b"synthetic-e15-hardware-compare-st01-key"
FORBIDDEN_OUTPUT_TOKENS = (
    "serial",
    "tenant_id",
    "device_id",
    "hostname",
    "mac_address",
    "raw_value",
    "15941709-aeca-49bd-bad5-7bda6f21a620",
    "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
)

CASES_DATA = json.loads(CASES_PATH.read_text(encoding="utf-8"))
CONTROLS_DATA = json.loads(CONTROLS_PATH.read_text(encoding="utf-8"))
CASES = CASES_DATA["cases"]
ROUTE_CASES = CASES_DATA["routes"]
QUERY_CASES = CASES_DATA["query_states"]
STATE_CASES = CASES_DATA["states"]
CONTROLS = CONTROLS_DATA["controls"]
NOW = CASES_DATA["now"]
REQUEST_ID = CASES_DATA["request_id"]
REVISION_IDS = CASES_DATA["revision_ids"]
PRODUCT_IDS = CASES_DATA["product_ids"]

EXCEPTION_TYPES: dict[str, type[Exception]] = {
    "CatalogLeakError": catalog_api.CatalogLeakError,
    "ShellSecurityError": shell_security.ShellSecurityError,
    "HardwareCompareContractError": routes.HardwareCompareContractError,
    "HardwareCompareModelError": model.HardwareCompareModelError,
}


def _store() -> catalog_api.HardwareCatalogStore:
    return catalog_api.HardwareCatalogStore(
        catalog_api.load_fixture(API_FIXTURE_PATH)["catalog"]
    )


def _serve_revision(revision_key: str) -> dict[str, Any]:
    revision_id = REVISION_IDS[revision_key]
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


def _assert_comparison_safe_output(comparison: dict[str, Any], label: str) -> None:
    assert comparison["collection"] == "hardware_catalog", label
    assert comparison["unit_data"] == "excluded", label
    assert comparison["personal_device"] is False, label
    assert comparison["capabilities"] == {"read_only": True, "actions": []}, label
    serialized = json.dumps(comparison).lower()
    for token in FORBIDDEN_OUTPUT_TOKENS:
        assert token not in serialized, f"{label}: leaked token {token!r}"
    catalog_api.assert_no_unit_data(comparison)
    assert shell_security.find_private_keys(comparison) == []
    assert shell_security.private_value_kind(serialized) is None


def test_fixture_layout_and_synthetic_labeling() -> None:
    assert FIXTURE_DIR.is_dir()
    assert README_PATH.is_file()
    assert CASES_PATH.is_file()
    assert CONTROLS_PATH.is_file()
    assert API_FIXTURE_PATH.is_file()
    assert PARENT_FIXTURE_PATH.is_file()
    assert CONTRACT_DOC_PATH.is_file()
    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()
    assert not (FIXTURE_DIR / "__init__.py").exists()

    for data in (CASES_DATA, CONTROLS_DATA):
        assert data["issue"] == 1119
        assert data["work_item"] == "UAD-E15-WP06-T01-ST01"
        assert data["parent_work_item"] == "UAD-E15-WP06-T01"
        assert data["synthetic"] is True
        assert data["synthetic_only"] is True
        assert data["contains_real_pii_or_serials"] is False
        assert "synthetic" in data["description"].lower()

    assert all(case.get("synthetic") is True and case["id"] for case in CASES)
    assert all(case.get("synthetic") is True and case["id"] for case in ROUTE_CASES)
    assert all(case.get("synthetic") is True and case["id"] for case in QUERY_CASES)
    assert all(case.get("synthetic") is True and case["id"] for case in STATE_CASES)
    assert all(ctrl.get("synthetic") is True and ctrl["control_id"] for ctrl in CONTROLS)
    assert len({case["id"] for case in CASES}) == len(CASES)
    assert len({ctrl["control_id"] for ctrl in CONTROLS}) == len(CONTROLS)

    required_case_categories = {
        "known_values",
        "equivalent_normalized",
        "missing_values",
        "unresolved_revision",
        "product_separation",
        "unit_mismatch",
        "verification_and_disputed",
        "view_filtering",
    }
    assert required_case_categories <= {case["category"] for case in CASES}

    required_control_categories = {
        "unit_data_leak_rejection",
        "shared_plane_isolation",
        "route_validation",
        "query_validation",
        "revision_scoping",
        "spec_and_evidence_validation",
        "fixture_and_state_validation",
    }
    assert required_control_categories <= {ctrl["category"] for ctrl in CONTROLS}

    parent_fixture = model.load_fixture(PARENT_FIXTURE_PATH)
    assert parent_fixture["synthetic"] is True


@pytest.mark.parametrize("case", CASES, ids=[c["id"] for c in CASES])
def test_golden_comparison_cases(case: dict[str, Any]) -> None:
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
        assert [row["name"] for row in comparison["rows"]] == expected["displayed_row_names"], case["id"]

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
        if "left_display" in row_expected:
            assert row["left"]["display"] == row_expected["left_display"], (case["id"], spec_name)
        if "right_display" in row_expected:
            assert row["right"]["display"] == row_expected["right_display"], (case["id"], spec_name)
        if "left_verification_status" in row_expected:
            assert row["left"]["verification_status"] == row_expected["left_verification_status"], (case["id"], spec_name)
        if "right_verification_status" in row_expected:
            assert row["right"]["verification_status"] == row_expected["right_verification_status"], (case["id"], spec_name)
        if "left_present" in row_expected:
            assert row["left"]["present"] is row_expected["left_present"], (case["id"], spec_name)
        if "right_present" in row_expected:
            assert row["right"]["present"] is row_expected["right_present"], (case["id"], spec_name)
        if "left_recorded_unknown" in row_expected:
            assert row["left"]["recorded_unknown"] is row_expected["left_recorded_unknown"], (case["id"], spec_name)
        if "right_recorded_unknown" in row_expected:
            assert row["right"]["recorded_unknown"] is row_expected["right_recorded_unknown"], (case["id"], spec_name)
        if "caveat_contains" in row_expected:
            assert row_expected["caveat_contains"] in (row["caveat"] or ""), (case["id"], spec_name)
        if "left_evidence_count" in row_expected:
            assert len(row["left"]["evidence"]) == row_expected["left_evidence_count"], (case["id"], spec_name)
        if "left_claim_displays" in row_expected:
            assert row["left"]["value"] is None, (case["id"], spec_name)
            assert [c["display"] for c in row["left"]["claims"]] == row_expected["left_claim_displays"], (case["id"], spec_name)
            assert all(c["evidence"] for c in row["left"]["claims"]), (case["id"], spec_name)


@pytest.mark.parametrize("case", ROUTE_CASES, ids=[c["id"] for c in ROUTE_CASES])
def test_route_cases(case: dict[str, Any]) -> None:
    match = routes.match_compare_route(case["path"])
    expected = case["expected"]
    if expected["match"] is False:
        assert match is None, case["id"]
    else:
        assert match is not None, case["id"]
        assert match.route.name == expected["route"], case["id"]
        assert routes.assert_shared_plane(match.route, None) is None


@pytest.mark.parametrize("case", QUERY_CASES, ids=[c["id"] for c in QUERY_CASES])
def test_query_state_cases(case: dict[str, Any]) -> None:
    query = _expand_handles(case["query"])
    expected = case["expected"]
    assert expected["valid"] is True
    parsed = routes.parse_compare_query(query)
    canonical = _expand_handles(expected["canonical"])
    assert routes.build_compare_query(**parsed) == canonical, case["id"]


@pytest.mark.parametrize("case", STATE_CASES, ids=[c["id"] for c in STATE_CASES])
def test_boundary_state_cases(case: dict[str, Any]) -> None:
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


def test_opaque_handles_and_wcag_semantics() -> None:
    rev_a0 = routes.revision_handle(REVISION_IDS["a0"])
    rev_b1 = routes.revision_handle(REVISION_IDS["b1"])
    assert routes.REVISION_HANDLE_PATTERN.fullmatch(rev_a0)
    assert rev_a0 == browse_routes.revision_handle(REVISION_IDS["a0"])
    assert rev_a0 != rev_b1
    assert REVISION_IDS["a0"] not in rev_a0
    assert shell_security.private_value_kind(rev_a0) is None

    contract = model.a11y_contract()
    assert contract["page_heading"]["id"] == "hardware-compare-heading"
    assert contract["skip_link"]["first_focusable"] is True
    assert contract["target_size_px"] == 44
    assert contract["non_color_only"] is True
    assert {"1.3.1", "1.4.3", "2.1.1", "2.4.1", "4.1.3"} <= set(contract["wcag_criteria"])

    comparison = model.build_revision_comparison(
        _serve_revision("a0"), _serve_revision("b1")
    )
    assert comparison["a11y"]["table"]["role"] == "table"
    assert len(comparison["a11y"]["table"]["column_headers"]) == 6
    assert comparison["tab_order"][0]["side"] == "left"
    assert comparison["tab_order"][1]["side"] == "right"
    assert [item["name"] for item in comparison["tab_order"][2:]] == [
        row["name"] for row in comparison["rows"]
    ]


def _leak_cases() -> list[dict[str, Any]]:
    ctrl = next(c for c in CONTROLS if c["control_id"] == "NC-CMP-001-UNIT-AND-PRIVACY-LEAKS")
    return ctrl["cases"]


@pytest.mark.parametrize("case", _leak_cases(), ids=[c["case_id"] for c in _leak_cases()])
def test_negative_control_unit_and_privacy_leaks(case: dict[str, Any]) -> None:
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


def test_negative_control_shared_plane_tenant_rejection() -> None:
    ctrl = next(c for c in CONTROLS if c["control_id"] == "NC-CMP-002-SHARED-PLANE-TENANT-REJECTION")
    for route in routes.ROUTE_SPECS:
        with pytest.raises(shell_security.ShellSecurityError) as exc_info:
            routes.assert_shared_plane(route, ctrl["tenant_id"])
        assert exc_info.value.code == ctrl["expected_code"]


def _route_rejection_cases() -> list[dict[str, Any]]:
    ctrl = next(c for c in CONTROLS if c["control_id"] == "NC-CMP-003-ROUTE-REJECTIONS")
    return ctrl["cases"]


@pytest.mark.parametrize("case", _route_rejection_cases(), ids=[c["case_id"] for c in _route_rejection_cases()])
def test_negative_control_route_rejections(case: dict[str, Any]) -> None:
    exc_type = EXCEPTION_TYPES[case["expected_exception"]]
    with pytest.raises(exc_type) as exc_info:
        routes.match_compare_route(case["path"])
    if "expected_code" in case:
        assert getattr(exc_info.value, "code", None) == case["expected_code"]


def _query_rejection_cases() -> list[dict[str, Any]]:
    ctrl = next(c for c in CONTROLS if c["control_id"] == "NC-CMP-004-QUERY-STATE-REJECTIONS")
    return ctrl["cases"]


@pytest.mark.parametrize("case", _query_rejection_cases(), ids=[c["case_id"] for c in _query_rejection_cases()])
def test_negative_control_query_rejections(case: dict[str, Any]) -> None:
    query = _expand_handles(case["query"])
    exc_type = EXCEPTION_TYPES[case["expected_exception"]]
    with pytest.raises(exc_type) as exc_info:
        routes.parse_compare_query(query)
    if "expected_code" in case:
        assert getattr(exc_info.value, "code", None) == case["expected_code"]


def _model_error_cases() -> list[dict[str, Any]]:
    cases: list[dict[str, Any]] = []
    for cid in ("NC-CMP-005-REVISION-SCOPING-AND-METADATA", "NC-CMP-006-SPEC-EVIDENCE-AND-VALUE-VALIDATION"):
        ctrl = next(c for c in CONTROLS if c["control_id"] == cid)
        cases.extend(ctrl["cases"])
    return cases


@pytest.mark.parametrize("case", _model_error_cases(), ids=[c["case_id"] for c in _model_error_cases()])
def test_negative_control_model_validation(case: dict[str, Any]) -> None:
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
        model.build_revision_comparison(
            left_doc, right_doc, view=case.get("view", "all")
        )
    assert case["expected_error_substring"] in str(exc_info.value).lower()


def test_negative_control_fixture_and_state_guards() -> None:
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
