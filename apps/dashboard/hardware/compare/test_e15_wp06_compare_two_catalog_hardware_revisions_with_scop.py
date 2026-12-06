"""Tests for comparing two catalog hardware revisions with scoped evidence (UAD-E15-WP06-T01).

Stdlib-only; runs under the repository's pytest command. Base catalog data comes
from the synthetic E13-09 fixture; no device, tenant or serial record is used.
"""

from __future__ import annotations

import copy
import json
from pathlib import Path
import sys
import tempfile
from urllib.parse import quote

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[3]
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

API_FIXTURE_PATH = ROOT / "services/api/catalog/hardware/fixtures.json"
FIXTURE_PATH = HERE / "fixtures.json"
DOC_PATH = ROOT / "docs/architecture/contracts/e15-06-hardware-compare.md"
SECRET = b"synthetic-hardware-compare-cursor-key"
NOW = 1767225600
REQUEST_ID = "dddddddd-dddd-4ddd-8ddd-dddddddddddd"
TENANT_A = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
PRODUCT_X100_ID = "uad-hw-prod:example-silicon/model-x100"


def _fixture():
    return model.load_fixture(FIXTURE_PATH)


def _store():
    return catalog_api.HardwareCatalogStore(
        catalog_api.load_fixture(API_FIXTURE_PATH)["catalog"]
    )


def _serve_revision(revision_id: str):
    path = catalog_api.BASE_PATH + "/revisions/" + quote(revision_id, safe="")
    return catalog_api.serve(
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


def _block(text: str, name: str) -> str:
    begin, end = f"<!-- BEGIN {name} -->", f"<!-- END {name} -->"
    assert text.count(begin) == 1 and text.count(end) == 1, name
    return text.split(begin, 1)[1].split(end, 1)[0].strip("\n")


def _row(comparison: dict, name: str) -> dict:
    return next(row for row in comparison["rows"] if row["name"] == name)


def test_api_dependency_fixture_is_available():
    assert API_FIXTURE_PATH.is_file()
    store = _store()
    assert len(store.revisions()) == 4


def test_route_cases():
    fixture = _fixture()
    for case in fixture["routes"]:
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
                continue
            assert match is not None, case["id"]
            assert match.route.name == expected["route"], case["id"]


def test_query_state_cases():
    fixture = _fixture()
    rev_a0 = routes.revision_handle(fixture["revision_a0_id"])
    rev_b1 = routes.revision_handle(fixture["revision_b1_id"])
    prd_x100 = browse_routes.product_handle(PRODUCT_X100_ID)
    for case in fixture["query_states"]:
        query = (
            case["query"]
            .replace("{rev_a0}", rev_a0)
            .replace("{rev_b1}", rev_b1)
            .replace("{prd_x100}", prd_x100)
        )
        expected = case["expected"]
        if expected.get("valid"):
            parsed = routes.parse_compare_query(query)
            canonical = (
                expected["canonical"]
                .replace("{rev_a0}", rev_a0)
                .replace("{rev_b1}", rev_b1)
            )
            assert routes.build_compare_query(**parsed) == canonical, case["id"]
        else:
            try:
                routes.parse_compare_query(query)
            except shell_security.ShellSecurityError:
                assert expected["error"] == "private_value_in_url", case["id"]
            except routes.HardwareCompareContractError:
                assert expected["error"] == "contract", case["id"]
            else:
                raise AssertionError(f"{case['id']}: expected a rejection")


def test_handles_are_opaque_and_stable():
    fixture = _fixture()
    a0 = routes.revision_handle(fixture["revision_a0_id"])
    b1 = routes.revision_handle(fixture["revision_b1_id"])
    assert routes.REVISION_HANDLE_PATTERN.fullmatch(a0)
    assert a0 == browse_routes.revision_handle(fixture["revision_a0_id"])
    assert a0 != b1
    assert fixture["revision_a0_id"] not in a0
    assert shell_security.private_value_kind(a0) is None


def test_shared_plane_rejects_tenant_context():
    for route in routes.ROUTE_SPECS:
        assert routes.assert_shared_plane(route, None) is None
        try:
            routes.assert_shared_plane(route, TENANT_A)
        except shell_security.ShellSecurityError as exc:
            assert exc.code == "tenant_context_on_shared_catalog"
        else:
            raise AssertionError(f"{route.name}: expected tenant context rejection")


def test_state_cases():
    fixture = _fixture()
    for case in fixture["states"]:
        state = model.compare_state(
            http_status=case.get("http_status"),
            document=case.get("document"),
            elapsed_ms=case.get("elapsed_ms", 0),
        )
        expected = case["expected"]
        assert state["status"] == expected["status"], case["id"]
        if "aria_busy" in expected:
            assert state["aria_busy"] is expected["aria_busy"], case["id"]
        if "code" in expected:
            assert state["code"] == expected["code"], case["id"]
        if "retryable" in expected:
            assert state["retryable"] is expected["retryable"], case["id"]
        if "politeness" in expected:
            assert state["aria"]["aria_live"] == expected["politeness"], case["id"]


def _build_case_comparison(fixture: dict, case: dict) -> dict:
    left_doc = copy.deepcopy(_serve_revision(fixture[case["left"]]).document)
    right_doc = copy.deepcopy(_serve_revision(fixture[case["right"]]).document)
    if case["kind"] == "synthetic_overlay":
        left_doc["revision"]["specifications"] = copy.deepcopy(case["left_specs"])
        right_doc["revision"]["specifications"] = copy.deepcopy(case["right_specs"])
    return model.build_revision_comparison(
        left_doc, right_doc, view=case.get("view", "all")
    )


def test_comparison_cases():
    fixture = _fixture()
    for case in fixture["comparisons"]:
        comparison = _build_case_comparison(fixture, case)
        expected = case["expected"]
        assert comparison["state"] == expected["state"], case["id"]
        for key, value in expected.items():
            if key == "state":
                continue
            if key in {"same_product"}:
                assert comparison[key] == value, (case["id"], key)
            else:
                assert comparison["summary"][key] == value, (case["id"], key)


def test_golden_mixed_comparison_details():
    fixture = _fixture()
    case = next(
        c for c in fixture["comparisons"] if c["id"] == "golden-mixed-comparison"
    )
    comparison = _build_case_comparison(fixture, case)

    # Equivalent normalized values across display units
    freq = _row(comparison, "max_frequency")
    assert freq["comparison_status"] == "equivalent"
    assert freq["equivalent"] is True
    assert freq["comparable"] is True
    assert freq["unit_converted"] is True
    assert freq["difference_inferred"] is False
    assert freq["delta"] == 0
    assert freq["delta_unit"] == "Hz"
    assert freq["left"]["display"] == "3 GHz"
    assert freq["left"]["normalized_value"] == 3000000000
    assert freq["right"]["display"] == "3000000000 Hz"
    assert freq["left"]["verification_status"] == "verified"
    assert freq["right"]["verification_status"] == "verified"

    l3 = _row(comparison, "cache_l3")
    assert l3["comparison_status"] == "equivalent"
    assert l3["delta"] == 0
    assert l3["delta_unit"] == "byte"
    assert l3["left"]["display"] == "16 MiB"
    assert l3["right"]["display"] == "16777216 byte"

    # Known different values with unit conversion (65 W vs 95000 mW -> +30 W)
    tdp = _row(comparison, "tdp")
    assert tdp["comparison_status"] == "different"
    assert tdp["comparable"] is True
    assert tdp["unit_converted"] is True
    assert tdp["difference_inferred"] is False
    assert tdp["delta"] == 30
    assert tdp["delta_unit"] == "W"
    assert tdp["delta_display"] == "+30 W"
    assert tdp["left"]["display"] == "65 W"
    assert tdp["right"]["display"] == "95000 mW"

    # Unverified value flagged explicitly
    base_freq = _row(comparison, "base_frequency")
    assert base_freq["comparison_status"] == "different"
    assert base_freq["has_unverified"] is True
    assert base_freq["left"]["verification_status"] == "unverified"
    assert base_freq["right"]["verification_status"] == "verified"
    assert base_freq["delta"] == 200000000
    assert "provisional" in base_freq["caveat"]

    # Unit mismatch: incompatible dimensions or unrecognized unit
    mem = _row(comparison, "memory_size")
    assert mem["comparison_status"] == "unit_mismatch"
    assert mem["comparable"] is False
    assert mem["unit_mismatch"] is True
    assert mem["difference_inferred"] is False
    assert mem["delta"] is None
    assert mem["left"]["display"] == "16 GiB"
    assert mem["right"]["display"] == "16 count"

    l2 = _row(comparison, "cache_l2")
    assert l2["comparison_status"] == "unit_mismatch"
    assert l2["comparable"] is False
    assert l2["delta"] is None
    assert l2["right"]["display"] == "2 bogomips"

    # Missing / unknown values: zero inferred difference
    cu = _row(comparison, "compute_units")
    assert cu["comparison_status"] == "unknown"
    assert cu["comparable"] is False
    assert cu["difference_inferred"] is False
    assert cu["missing_sides"] == ["right"]
    assert cu["delta"] is None
    assert cu["left"]["display"] == "32 count"
    assert cu["right"]["display"] == "unknown"

    threads = _row(comparison, "threads")
    assert threads["comparison_status"] == "unknown"
    assert threads["missing_sides"] == ["left", "right"]
    assert threads["delta"] is None

    # Disputed values: all claims and evidence preserved without coercion
    cores = _row(comparison, "cores")
    assert cores["comparison_status"] == "disputed"
    assert cores["comparable"] is False
    assert cores["difference_inferred"] is False
    assert cores["disputed_sides"] == ["left"]
    assert cores["delta"] is None
    assert cores["left"]["verification_status"] == "disputed"
    assert cores["left"]["value"] is None
    assert len(cores["left"]["claims"]) == 2
    assert cores["left"]["claims"][0]["display"] == "8 count"
    assert cores["left"]["claims"][1]["display"] == "10 count"
    assert cores["left"]["claims"][1]["evidence"][0]["rights"] == "cleared"


def test_no_inferred_difference_for_missing_or_unresolved():
    fixture = _fixture()
    left = _serve_revision(fixture["revision_a0_id"]).document
    right = _serve_revision(fixture["revision_unresolved_id"]).document
    comparison = model.build_revision_comparison(left, right)

    assert comparison["right"]["resolved"] is False
    assert comparison["right"]["label"] is None
    assert comparison["right"]["caveat"]
    assert comparison["summary"]["inferred_differences"] == 0
    for row in comparison["rows"]:
        assert row["comparison_status"] == "unknown"
        assert row["comparable"] is False
        assert row["difference_inferred"] is False
        assert row["delta"] is None

    # Cross-product check: Model Y200 product-level specs do not leak onto revision Y200/a0
    y200 = _serve_revision(fixture["revision_y200_id"]).document
    cross = model.build_revision_comparison(left, y200)
    assert cross["same_product"] is False
    assert _row(cross, "memory_size")["right"]["has_value"] is False
    assert _row(cross, "compute_units")["right"]["has_value"] is False


def test_scoped_evidence_rejects_foreign_subject_id():
    fixture = _fixture()
    left = copy.deepcopy(_serve_revision(fixture["revision_a0_id"]).document)
    right = copy.deepcopy(_serve_revision(fixture["revision_b1_id"]).document)
    left["revision"]["specifications"][0]["subject_id"] = PRODUCT_X100_ID
    try:
        model.build_revision_comparison(left, right)
    except model.HardwareCompareModelError as exc:
        assert "outside revision" in str(exc)
    else:
        raise AssertionError("expected HardwareCompareModelError for product-scoped spec on revision")


def test_view_filters_and_empty_state():
    fixture = _fixture()
    mixed_case = next(
        c for c in fixture["comparisons"] if c["id"] == "golden-mixed-comparison"
    )
    left_doc = copy.deepcopy(_serve_revision(fixture[mixed_case["left"]]).document)
    right_doc = copy.deepcopy(_serve_revision(fixture[mixed_case["right"]]).document)
    left_doc["revision"]["specifications"] = copy.deepcopy(mixed_case["left_specs"])
    right_doc["revision"]["specifications"] = copy.deepcopy(mixed_case["right_specs"])

    diffs = model.build_revision_comparison(left_doc, right_doc, view="differences")
    assert diffs["state"] == "ready"
    assert [row["name"] for row in diffs["rows"]] == ["base_frequency", "tdp"]
    assert diffs["summary"]["total_specs"] == 9
    assert diffs["summary"]["displayed_specs"] == 2

    disputed = model.build_revision_comparison(left_doc, right_doc, view="disputed")
    assert disputed["state"] == "ready"
    assert [row["name"] for row in disputed["rows"]] == ["cores"]

    e13_left = _serve_revision(fixture["revision_a0_id"]).document
    e13_right = _serve_revision(fixture["revision_b1_id"]).document
    empty_disputed = model.build_revision_comparison(e13_left, e13_right, view="disputed")
    assert empty_disputed["state"] == "empty"
    assert empty_disputed["rows"] == []


def test_fail_closed_validation_negative_cases():
    fixture = _fixture()
    base_left = _serve_revision(fixture["revision_a0_id"]).document
    base_right = _serve_revision(fixture["revision_b1_id"]).document

    # 1. Self-comparison rejected
    try:
        model.build_revision_comparison(base_left, copy.deepcopy(base_left))
    except model.HardwareCompareModelError:
        pass
    else:
        raise AssertionError("expected HardwareCompareModelError for self-comparison")

    # 2. Uncleared evidence rejected
    bad_rights = copy.deepcopy(base_left)
    bad_rights["revision"]["evidence"][0]["rights"] = "not_cleared"
    try:
        model.build_revision_comparison(bad_rights, base_right)
    except model.HardwareCompareModelError:
        pass
    else:
        raise AssertionError("expected HardwareCompareModelError for unpublishable rights")

    # 3. Cleared evidence without terms rejected
    missing_terms = copy.deepcopy(base_left)
    missing_terms["revision"]["evidence"][0]["rights"] = "cleared"
    missing_terms["revision"]["evidence"][0]["terms"] = None
    try:
        model.build_revision_comparison(missing_terms, base_right)
    except model.HardwareCompareModelError:
        pass
    else:
        raise AssertionError("expected HardwareCompareModelError for cleared evidence without terms")

    # 4. Unknown spec with non-null value rejected
    unknown_with_val = copy.deepcopy(base_left)
    unknown_with_val["revision"]["specifications"] = [
        {"name": "tdp", "value": 65, "unit": "W", "value_status": "unknown", "present": True, "evidence": base_left["revision"]["evidence"]}
    ]
    try:
        model.build_revision_comparison(unknown_with_val, base_right)
    except model.HardwareCompareModelError:
        pass
    else:
        raise AssertionError("expected HardwareCompareModelError for unknown spec with non-null value")

    # 5. Negative or boolean spec value rejected
    for bad_val in (-1, True):
        bad_num = copy.deepcopy(base_left)
        bad_num["revision"]["specifications"] = [
            {"name": "tdp", "value": bad_val, "unit": "W", "value_status": "published", "present": True, "evidence": base_left["revision"]["evidence"]}
        ]
        try:
            model.build_revision_comparison(bad_num, base_right)
        except model.HardwareCompareModelError:
            pass
        else:
            raise AssertionError(f"expected HardwareCompareModelError for value={bad_val!r}")

    # 6. Disputed spec without >= 2 claims rejected
    bad_disputed = copy.deepcopy(base_left)
    bad_disputed["revision"]["specifications"] = [
        {
            "name": "cores",
            "verification_status": "disputed",
            "claims": [
                {"value": 8, "unit": "count", "value_status": "published", "evidence": base_left["revision"]["evidence"]}
            ],
        }
    ]
    try:
        model.build_revision_comparison(bad_disputed, base_right)
    except model.HardwareCompareModelError:
        pass
    else:
        raise AssertionError("expected HardwareCompareModelError for disputed spec with < 2 claims")

    # 7. Unresolved revision with non-null label rejected
    bad_unresolved = copy.deepcopy(_serve_revision(fixture["revision_unresolved_id"]).document)
    bad_unresolved["revision"]["revision_label"] = "C2"
    try:
        model.build_revision_comparison(base_left, bad_unresolved)
    except model.HardwareCompareModelError:
        pass
    else:
        raise AssertionError("expected HardwareCompareModelError for unresolved revision with label")

    # 8. Unit / device / serial leaks rejected before rendering
    leak_top = copy.deepcopy(base_left)
    leak_top["serial_number"] = "EXAMPLE-NOT-A-SERIAL"
    try:
        model.build_revision_comparison(leak_top, base_right)
    except catalog_api.CatalogLeakError:
        pass
    else:
        raise AssertionError("expected CatalogLeakError for serial_number")

    leak_nested = copy.deepcopy(base_left)
    leak_nested["revision"]["evidence"][0]["device_id"] = "EXAMPLE-DEVICE"
    try:
        model.build_revision_comparison(leak_nested, base_right)
    except catalog_api.CatalogLeakError:
        pass
    else:
        raise AssertionError("expected CatalogLeakError for nested device_id")


def test_passive_only_and_no_unit_data():
    fixture = _fixture()
    left = _serve_revision(fixture["revision_a0_id"]).document
    right = _serve_revision(fixture["revision_b1_id"]).document
    comparison = model.build_revision_comparison(left, right)

    assert comparison["collection"] == "hardware_catalog"
    assert comparison["unit_data"] == "excluded"
    assert comparison["personal_device"] is False
    assert comparison["capabilities"] == {"read_only": True, "actions": []}

    serialized = json.dumps(comparison).lower()
    for token in (
        "serial",
        "tenant_id",
        "device_id",
        "hostname",
        "mac_address",
        "raw_value",
        "15941709-aeca-49bd-bad5-7bda6f21a620",
        "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
    ):
        assert token not in serialized, token


def test_a11y_semantics_and_tab_order():
    fixture = _fixture()
    contract = model.a11y_contract()
    assert contract["page_heading"] == {
        "level": 1,
        "id": "hardware-compare-heading",
        "text": "Compare hardware revisions",
    }
    assert contract["section_heading_level"] == 2
    assert contract["item_heading_level"] == 3
    assert contract["skip_link"]["first_focusable"] is True
    assert {region["aria_live"] for region in contract["live_regions"]} == {
        "polite",
        "assertive",
    }
    assert {"1.3.1", "2.4.1", "4.1.3"} <= set(contract["wcag_criteria"])
    assert contract["target_size_px"] == 44
    assert contract["non_color_only"] is True

    left = _serve_revision(fixture["revision_a0_id"]).document
    right = _serve_revision(fixture["revision_b1_id"]).document
    comparison = model.build_revision_comparison(left, right)
    assert comparison["a11y"]["table"]["role"] == "table"
    assert len(comparison["a11y"]["table"]["column_headers"]) == 6
    assert comparison["tab_order"][0]["side"] == "left"
    assert comparison["tab_order"][1]["side"] == "right"
    assert [item["name"] for item in comparison["tab_order"][2:]] == [
        row["name"] for row in comparison["rows"]
    ]


def test_load_fixture_rejects_invalid():
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / "fixture.json"
        path.write_text(json.dumps({"synthetic": False}), encoding="utf-8")
        try:
            model.load_fixture(path)
        except model.HardwareCompareModelError:
            pass
        else:
            raise AssertionError(
                "expected HardwareCompareModelError for a non-synthetic fixture"
            )


def test_document_matches_contract():
    fixture = _fixture()
    text = DOC_PATH.read_text(encoding="utf-8")
    assert _block(text, "ROUTE TABLE") == routes.render_route_table()
    assert _block(text, "CASE TABLE") == model.render_case_table(fixture)
