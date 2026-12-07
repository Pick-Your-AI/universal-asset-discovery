"""Offline contract tests for UAD-E15-WP08-T01-ST01 (#1123).

Exercises every synthetic case and negative control at
``tests/fixtures/uad/e15/software/compare/`` against the parent T01 modules
(``apps/dashboard/software/compare/e15_wp08_compare_software_releases_on_verified_evidence_a_model.py``
and ``e15_wp08_compare_software_releases_on_verified_evidence_a_routes.py``) and
the E13-10 software catalog API fixture, covering:
  - Synthetic prereleases (SemVer prerelease vs stable, numeric prerelease
    identifiers, build metadata equivalence with raw_differs, PEP 440 .dev/a/rc/post/+local)
  - Synthetic distro versions (Debian epochs and tilde prereleases, RPM tilde vs caret)
  - Track/edition/product separation, cross-scheme mismatch, opaque equality, and unparseable SemVer
  - Platform compatibility counts and package ecosystem comparison without merging
  - Unknown, absent, unverified, and conflicting features, licenses, and evidence rights
  - Shared-plane routing, opaque swr_<16hex> handles, boundary states, and WCAG 2.2 AA
  - Fail-closed negative controls for leaks, routes, queries, evidence, features, and licenses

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
from services.api.catalog.software import software_catalog_api as catalog_api  # noqa: E402
from apps.dashboard.architecture.shell import dashboard_security as shell_security  # noqa: E402
from apps.dashboard.software.compare import (  # noqa: E402
    e15_wp08_compare_software_releases_on_verified_evidence_a_model as model,
    e15_wp08_compare_software_releases_on_verified_evidence_a_routes as routes,
)

FIXTURE_DIR = ROOT / "tests" / "fixtures" / "uad" / "e15" / "software" / "compare"
CASES_PATH = FIXTURE_DIR / "cases.json"
CONTROLS_PATH = FIXTURE_DIR / "negative-controls.json"
README_PATH = FIXTURE_DIR / "README.md"
API_FIXTURE_PATH = ROOT / "services" / "api" / "catalog" / "software" / "fixtures.json"
PARENT_FIXTURE_PATH = ROOT / "apps" / "dashboard" / "software" / "compare" / "fixtures.json"
CONTRACT_DOC_PATH = ROOT / "docs" / "architecture" / "contracts" / "e15-08-software-compare.md"

SECRET = b"synthetic-e15-software-compare-st01-key"
FORBIDDEN_OUTPUT_TOKENS = (
    "serial",
    "tenant_id",
    "device_id",
    "installation_id",
    "install_path",
    "hostname",
    "mac_address",
    "raw_value",
    "hosts_count",
    "installed_count",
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
RELEASE_IDS = CASES_DATA["release_ids"]

EXCEPTION_TYPES: dict[str, type[Exception]] = {
    "CatalogLeakError": catalog_api.CatalogLeakError,
    "ShellSecurityError": shell_security.ShellSecurityError,
    "SoftwareCompareContractError": routes.SoftwareCompareContractError,
    "SoftwareCompareModelError": model.SoftwareCompareModelError,
}


def _store() -> catalog_api.SoftwareCatalogStore:
    return catalog_api.SoftwareCatalogStore(
        catalog_api.load_fixture(API_FIXTURE_PATH)["catalog"]
    )


def _serve_release(release_id: str) -> dict[str, Any]:
    path = catalog_api.BASE_PATH + "/releases/" + quote(release_id, safe="")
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


def _expand_handles(text: str) -> str:
    left_h = routes.release_handle(RELEASE_IDS["community"])
    right_h = routes.release_handle(RELEASE_IDS["enterprise"])
    return text.replace("{left_handle}", left_h).replace("{right_handle}", right_h)


def _assert_comparison_safe_output(card: dict[str, Any], label: str) -> None:
    assert card["card_kind"] == "software_release_comparison", label
    assert card["collection"] == "software_catalog", label
    assert card["unit_data"] == "excluded", label
    assert card["counts"] == "catalog_only", label
    assert card["version_comparison"]["coerced"] is False, label
    serialized = json.dumps(card).lower()
    for token in FORBIDDEN_OUTPUT_TOKENS:
        assert token not in serialized, f"{label}: leaked token {token!r}"
    model.assert_compare_safe(card)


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
        assert data["issue"] == 1123
        assert data["work_item"] == "UAD-E15-WP08-T01-ST01"
        assert data["parent_work_item"] == "UAD-E15-WP08-T01"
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
        "api_baseline",
        "synthetic_prerelease",
        "distro_version",
        "incomparable_and_tracks",
        "platform_ecosystem",
        "unknown_feature_and_license",
    }
    assert required_case_categories <= {case["category"] for case in CASES}

    required_control_categories = {
        "unit_data_leak_rejection",
        "shared_plane_isolation",
        "route_validation",
        "query_validation",
        "evidence_and_version_validation",
        "feature_and_license_validation",
        "fixture_and_state_validation",
    }
    assert required_control_categories <= {ctrl["category"] for ctrl in CONTROLS}

    parent_fixture = model.load_fixture(PARENT_FIXTURE_PATH)
    assert parent_fixture["synthetic"] is True


@pytest.mark.parametrize("case", CASES, ids=[c["id"] for c in CASES])
def test_golden_comparison_cases(case: dict[str, Any]) -> None:
    if case["source"] == "api":
        left_doc = _serve_release(case["left_id"])
        right_doc = _serve_release(case["right_id"])
    else:
        left_doc = copy.deepcopy(case["left"])
        right_doc = copy.deepcopy(case["right"])

    card = model.build_release_comparison(
        left_doc,
        right_doc,
        platform=case.get("platform"),
        package_type=case.get("package_type"),
    )
    _assert_comparison_safe_output(card, case["id"])

    vc = card["version_comparison"]
    tc = card["track_comparison"]
    pc = card["platform_comparison"]
    fc = card["feature_comparison"]["summary"]
    lc = card["license_comparison"]
    ec = card["evidence_comparison"]
    expected = case["expected"]

    metric_extractors = {
        "comparison_state": vc["comparison_state"],
        "comparable": vc["comparable"],
        "outcome": vc["outcome"],
        "ordering": vc["ordering"],
        "reason": vc["reason"],
        "coerced": vc["coerced"],
        "raw_differs": vc["raw_differs"],
        "prerelease_involved": vc["prerelease_involved"],
        "post_release_involved": vc["post_release_involved"],
        "epoch_involved": vc.get("epoch_involved"),
        "left_prerelease": vc["left"]["prerelease"],
        "right_prerelease": vc["right"]["prerelease"],
        "right_post_release": vc["right"]["post_release"],
        "left_raw": vc["left"]["raw"],
        "right_raw": vc["right"]["raw"],
        "same_product": tc["same_product"],
        "same_track": tc["same_track"],
        "cross_track": tc["cross_track"],
        "track_status": tc["track_status"],
        "left_release_date_status": card["left"]["release_date_status"],
        "right_release_date_status": card["right"]["release_date_status"],
        "left_compatible": pc["left"]["platform_summary"]["compatible"],
        "left_incompatible": pc["left"]["platform_summary"]["incompatible"],
        "left_unknown_platform": pc["left"]["platform_summary"]["unknown"],
        "right_compatible": pc["right"]["platform_summary"]["compatible"],
        "right_incompatible": pc["right"]["platform_summary"]["incompatible"],
        "right_unknown_platform": pc["right"]["platform_summary"]["unknown"],
        "left_packages": len(pc["left"]["packages"]),
        "left_filtered_out": pc["left"]["filtered_out_packages"],
        "right_packages": len(pc["right"]["packages"]),
        "right_filtered_out": pc["right"]["filtered_out_packages"],
        "shared_ecosystems": len(pc["shared_ecosystems"]),
        "left_mismatch_count": pc["left"]["mismatch_count"],
        "right_mismatch_count": pc["right"]["mismatch_count"],
        "right_only_ecosystems": pc["right_only_ecosystems"],
        "feature_state": fc["state"],
        "feature_same": fc["same"],
        "feature_different": fc["different"],
        "feature_unknown": fc["unknown"],
        "feature_unverified": fc["unverified"],
        "unknown_features": fc["unknown_features"],
        "license_outcome": lc["outcome"],
        "license_unknown": lc["license_unknown"],
        "license_incompatible": lc["license_incompatible"],
        "evidence_status": ec["status"],
        "all_verified": ec["all_verified"],
    }

    for key, val in expected.items():
        if key == "incomparable_reasons_contains":
            for reason in val:
                assert reason in card["incomparable_reasons"], (case["id"], reason)
        elif key == "ecosystem_ordering":
            for eco, exp_ord in val.items():
                entry = next(
                    item for item in pc["ecosystem_version_comparisons"] if item["ecosystem"] == eco
                )
                assert entry["ordering"] == exp_ord, (case["id"], eco)
        elif key == "ecosystem_comparison_reason":
            for eco, exp_reason in val.items():
                entry = next(
                    item for item in pc["ecosystem_version_comparisons"] if item["ecosystem"] == eco
                )
                assert entry["reason"] == exp_reason, (case["id"], eco)
        else:
            assert metric_extractors[key] == val, (case["id"], key)


@pytest.mark.parametrize("case", ROUTE_CASES, ids=[c["id"] for c in ROUTE_CASES])
def test_route_cases(case: dict[str, Any]) -> None:
    path = _expand_handles(case["path"])
    match = routes.match_compare_route(path)
    expected = case["expected"]
    if expected["match"] is False:
        assert match is None, case["id"]
    else:
        assert match is not None, case["id"]
        assert match.route.name == expected["route"], case["id"]
        has_handles = match.left_handle is not None and match.right_handle is not None
        assert has_handles is expected["handles"], case["id"]
        assert routes.assert_shared_plane(match.route, None) is None


@pytest.mark.parametrize("case", QUERY_CASES, ids=[c["id"] for c in QUERY_CASES])
def test_query_state_cases(case: dict[str, Any]) -> None:
    query = _expand_handles(case["query"])
    expected = case["expected"]
    assert expected["valid"] is True
    parsed = routes.parse_compare_query(query, route_name=case["route"])
    canonical = _expand_handles(expected["canonical"])
    assert routes.build_compare_query(**parsed) == canonical, case["id"]


@pytest.mark.parametrize("case", STATE_CASES, ids=[c["id"] for c in STATE_CASES])
def test_boundary_state_cases(case: dict[str, Any]) -> None:
    state = model.software_compare_state(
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
    left_h = routes.release_handle(RELEASE_IDS["community"])
    right_h = routes.release_handle(RELEASE_IDS["enterprise"])
    assert routes.RELEASE_HANDLE_PATTERN.fullmatch(left_h)
    assert routes.RELEASE_HANDLE_PATTERN.fullmatch(right_h)
    assert left_h == routes.release_handle(RELEASE_IDS["community"])
    assert left_h != right_h
    assert RELEASE_IDS["community"] not in left_h
    assert shell_security.private_value_kind(left_h) is None

    contract = model.a11y_contract()
    assert contract["page_heading"] == {
        "level": 1,
        "id": "software-compare-heading",
        "text": "Compare software releases",
    }
    assert contract["skip_link"]["first_focusable"] is True
    assert contract["target_size_px"] == 44
    assert contract["non_color_only"] is True
    assert {"1.3.1", "1.4.3", "2.1.1", "2.4.1", "4.1.3"} <= set(contract["wcag_criteria"])

    card = model.build_release_comparison(
        _serve_release(RELEASE_IDS["community"]),
        _serve_release(RELEASE_IDS["enterprise"]),
    )
    assert card["a11y"]["comparison_table"]["role"] == "table"
    assert card["a11y"]["feature_list"]["role"] == "list"
    assert card["a11y"]["tab_order"][:2] == [left_h, right_h]


def _leak_cases() -> list[dict[str, Any]]:
    ctrl = next(c for c in CONTROLS if c["control_id"] == "NC-SW-CMP-001-UNIT-AND-PRIVACY-LEAKS")
    return ctrl["cases"]


@pytest.mark.parametrize("case", _leak_cases(), ids=[c["case_id"] for c in _leak_cases()])
def test_negative_control_unit_and_privacy_leaks(case: dict[str, Any]) -> None:
    exc_type = EXCEPTION_TYPES[case["expected_exception"]]
    if case["kind"] == "assert_compare_safe":
        with pytest.raises(exc_type) as exc_info:
            model.assert_compare_safe(case["payload"])
        if "expected_error_substring" in case:
            assert case["expected_error_substring"] in str(exc_info.value).lower()
        if "expected_code" in case:
            assert getattr(exc_info.value, "code", None) == case["expected_code"]
        return

    left_doc = _serve_release(RELEASE_IDS["community"])
    right_doc = _serve_release(RELEASE_IDS["enterprise"])
    if case["side"] == "left":
        left_doc = _apply_patch(left_doc, case["patch"])
    else:
        right_doc = _apply_patch(right_doc, case["patch"])

    with pytest.raises(exc_type) as exc_info:
        model.build_release_comparison(left_doc, right_doc)
    if "expected_error_substring" in case:
        assert case["expected_error_substring"] in str(exc_info.value).lower()
    if "expected_code" in case:
        assert getattr(exc_info.value, "code", None) == case["expected_code"]


def test_negative_control_shared_plane_tenant_rejection() -> None:
    ctrl = next(c for c in CONTROLS if c["control_id"] == "NC-SW-CMP-002-SHARED-PLANE-TENANT-REJECTION")
    for route in routes.ROUTE_SPECS:
        with pytest.raises(shell_security.ShellSecurityError) as exc_info:
            routes.assert_shared_plane(route, ctrl["tenant_id"])
        assert exc_info.value.code == ctrl["expected_code"]


def _route_rejection_cases() -> list[dict[str, Any]]:
    ctrl = next(c for c in CONTROLS if c["control_id"] == "NC-SW-CMP-003-ROUTE-REJECTIONS")
    return ctrl["cases"]


@pytest.mark.parametrize("case", _route_rejection_cases(), ids=[c["case_id"] for c in _route_rejection_cases()])
def test_negative_control_route_rejections(case: dict[str, Any]) -> None:
    path = _expand_handles(case["path"])
    exc_type = EXCEPTION_TYPES[case["expected_exception"]]
    with pytest.raises(exc_type) as exc_info:
        routes.match_compare_route(path)
    if "expected_code" in case:
        assert getattr(exc_info.value, "code", None) == case["expected_code"]


def _query_rejection_cases() -> list[dict[str, Any]]:
    ctrl = next(c for c in CONTROLS if c["control_id"] == "NC-SW-CMP-004-QUERY-STATE-REJECTIONS")
    return ctrl["cases"]


@pytest.mark.parametrize("case", _query_rejection_cases(), ids=[c["case_id"] for c in _query_rejection_cases()])
def test_negative_control_query_rejections(case: dict[str, Any]) -> None:
    if "query_repeat" in case:
        rep = case["query_repeat"]
        query = rep["prefix"] + (rep["char"] * rep["count"])
    else:
        query = _expand_handles(case["query"])
    exc_type = EXCEPTION_TYPES[case["expected_exception"]]
    with pytest.raises(exc_type) as exc_info:
        routes.parse_compare_query(query, route_name=case["route"])
    if "expected_code" in case:
        assert getattr(exc_info.value, "code", None) == case["expected_code"]


def _model_validation_cases() -> list[dict[str, Any]]:
    cases: list[dict[str, Any]] = []
    for cid in (
        "NC-SW-CMP-005-EVIDENCE-AND-VERSION-VALIDATION",
        "NC-SW-CMP-006-FEATURE-AND-LICENSE-VALIDATION",
    ):
        ctrl = next(c for c in CONTROLS if c["control_id"] == cid)
        cases.extend(ctrl["cases"])
    return cases


@pytest.mark.parametrize("case", _model_validation_cases(), ids=[c["case_id"] for c in _model_validation_cases()])
def test_negative_control_model_validation(case: dict[str, Any]) -> None:
    left_doc = _serve_release(RELEASE_IDS["community"])
    right_doc = _serve_release(RELEASE_IDS["enterprise"])
    if case["side"] == "left":
        left_doc = _apply_patch(left_doc, case["patch"])
    else:
        right_doc = _apply_patch(right_doc, case["patch"])

    exc_type = EXCEPTION_TYPES[case["expected_exception"]]
    with pytest.raises(exc_type) as exc_info:
        model.build_release_comparison(
            left_doc,
            right_doc,
            platform=case.get("platform"),
            package_type=case.get("package_type"),
        )
    assert case["expected_error_substring"] in str(exc_info.value).lower()


def test_negative_control_fixture_and_state_guards() -> None:
    ctrl = next(c for c in CONTROLS if c["control_id"] == "NC-SW-CMP-007-FIXTURE-AND-STATE-GUARDS")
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
                model.software_compare_state(http_status=case["http_status"])
        else:
            raise AssertionError(f"unexpected guard kind: {case['kind']!r}")
