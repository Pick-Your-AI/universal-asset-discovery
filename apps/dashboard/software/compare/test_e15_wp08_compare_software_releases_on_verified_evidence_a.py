"""Tests for shared-plane software release comparison (UAD-E15-WP08-T01, #1093).

Stdlib-only; 100% offline; runs under the repository's pytest command.
Baseline catalog records come from the synthetic E13-10 fixture; inline
synthetic release pairs exercise prerelease, distro epoch/tilde/caret,
cross-track, cross-scheme, opaque and unknown feature/license/evidence cases.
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
from services.api.catalog.software import software_catalog_api as catalog_api  # noqa: E402
from apps.dashboard.architecture.shell import dashboard_security as shell_security  # noqa: E402
from apps.dashboard.software.compare import (  # noqa: E402
    e15_wp08_compare_software_releases_on_verified_evidence_a_model as model,
    e15_wp08_compare_software_releases_on_verified_evidence_a_routes as routes,
)

API_FIXTURE_PATH = ROOT / "services/api/catalog/software/fixtures.json"
FIXTURE_PATH = HERE / "fixtures.json"
DOC_PATH = ROOT / "docs/architecture/contracts/e15-08-software-compare.md"
SECRET = b"synthetic-software-compare-cursor-key"
NOW = 1767225600
REQUEST_ID = "dddddddd-dddd-4ddd-8ddd-dddddddddddd"
TENANT_A = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"


def _fixture():
    return model.load_fixture(FIXTURE_PATH)


def _store(fixture=None):
    dataset = (fixture or catalog_api.load_fixture(API_FIXTURE_PATH))["catalog"]
    return catalog_api.SoftwareCatalogStore(dataset)


def _serve(store, path, query=None):
    return catalog_api.serve(
        store,
        method="GET",
        path=path,
        context=request_context.RequestContext(
            request_id=REQUEST_ID, plane=request_context.Plane.SHARED_CATALOG
        ),
        principal_kind=boundaries.PrincipalKind.INTERACTIVE_USER,
        scopes={"catalog:read"},
        secret=SECRET,
        query=query,
        now=NOW,
    )


def _release_path(release_id: str) -> str:
    return catalog_api.BASE_PATH + "/releases/" + quote(release_id, safe="")


def _block(text: str, name: str) -> str:
    begin, end = f"<!-- BEGIN {name} -->", f"<!-- END {name} -->"
    assert text.count(begin) == 1 and text.count(end) == 1, name
    return text.split(begin, 1)[1].split(end, 1)[0].strip("\n")


def _extract_comparison_metric(card: dict, key: str):
    vc = card["version_comparison"]
    tc = card["track_comparison"]
    pc = card["platform_comparison"]
    fc = card["feature_comparison"]["summary"]
    lc = card["license_comparison"]
    ec = card["evidence_comparison"]
    mapping = {
        "comparison_state": vc["comparison_state"],
        "outcome": vc["outcome"],
        "ordering": vc["ordering"],
        "reason": vc["reason"],
        "coerced": vc["coerced"],
        "raw_differs": vc["raw_differs"],
        "prerelease_involved": vc["prerelease_involved"],
        "post_release_involved": vc["post_release_involved"],
        "epoch_involved": vc.get("epoch_involved"),
        "same_track": tc["same_track"],
        "cross_track": tc["cross_track"],
        "track_status": tc["track_status"],
        "left_compatible": pc["left"]["platform_summary"]["compatible"],
        "left_incompatible": pc["left"]["platform_summary"]["incompatible"],
        "right_compatible": pc["right"]["platform_summary"]["compatible"],
        "right_incompatible": pc["right"]["platform_summary"]["incompatible"],
        "left_packages": len(pc["left"]["packages"]),
        "left_filtered_out": pc["left"]["filtered_out_packages"],
        "right_packages": len(pc["right"]["packages"]),
        "right_filtered_out": pc["right"]["filtered_out_packages"],
        "shared_ecosystems": len(pc["shared_ecosystems"]),
        "feature_state": fc["state"],
        "feature_same": fc["same"],
        "feature_unknown": fc["unknown"],
        "feature_unverified": fc["unverified"],
        "license_outcome": lc["outcome"],
        "license_unknown": lc["license_unknown"],
        "evidence_status": ec["status"],
    }
    return mapping[key]


def test_api_dependency_fixture_is_available():
    assert API_FIXTURE_PATH.is_file()
    store = _store()
    assert len(store.releases()) == 3


def test_route_cases():
    fixture = _fixture()
    left_h = routes.release_handle(fixture["left_release_id"])
    right_h = routes.release_handle(fixture["right_release_id"])
    for case in fixture["routes"]:
        path = case["path"].replace("{left_handle}", left_h).replace("{right_handle}", right_h)
        expected = case["expected"]
        try:
            match = routes.match_compare_route(path)
        except shell_security.ShellSecurityError as exc:
            assert expected.get("error") == "private_value_in_url", case["id"]
            assert exc.code == "private_value_in_url", case["id"]
        except routes.SoftwareCompareContractError:
            assert expected.get("error") == "contract", case["id"]
        else:
            if expected.get("match") is False:
                assert match is None, case["id"]
                continue
            assert match is not None, case["id"]
            assert match.route.name == expected["route"], case["id"]
            has_handles = match.left_handle is not None and match.right_handle is not None
            assert has_handles is expected["handles"], case["id"]


def test_route_path_edge_rejections():
    for bad_path in (
        "catalog/software/compare",
        "https://example.invalid/catalog/software/compare",
        "/catalog/software/compare#frag",
        "/catalog/software/compare/with space",
        "/catalog/software/compare/../other",
    ):
        try:
            routes.match_compare_route(bad_path)
        except routes.SoftwareCompareContractError:
            pass
        else:
            raise AssertionError(f"expected contract error for {bad_path!r}")


def test_query_state_cases():
    fixture = _fixture()
    left_h = routes.release_handle(fixture["left_release_id"])
    right_h = routes.release_handle(fixture["right_release_id"])
    for case in fixture["query_states"]:
        expected = case["expected"]
        raw_query = case["query"].replace("{left_handle}", left_h).replace("{right_handle}", right_h)
        if expected.get("valid"):
            parsed = routes.parse_compare_query(raw_query, route_name=case["route"])
            canonical = expected["canonical"].replace("{left_handle}", left_h).replace("{right_handle}", right_h)
            assert routes.build_compare_query(**parsed) == canonical, case["id"]
        else:
            try:
                routes.parse_compare_query(raw_query, route_name=case["route"])
            except shell_security.ShellSecurityError:
                assert expected["error"] == "private_value_in_url", case["id"]
            except routes.SoftwareCompareContractError:
                assert expected["error"] == "contract", case["id"]
            else:
                raise AssertionError(f"{case['id']}: expected rejection")


def test_query_edge_rejections():
    left_h = routes.release_handle("uad-sw-rel:example-a")
    right_h = routes.release_handle("uad-sw-rel:example-b")
    for bad_query in (
        f"right={right_h}",
        "package_type=brew",
        f"platform=linux\x07",
        "platform=" + ("a" * 201),
    ):
        try:
            routes.parse_compare_query(bad_query, route_name="software-compare")
        except routes.SoftwareCompareContractError:
            pass
        else:
            raise AssertionError(f"expected rejection for {bad_query!r}")
    try:
        routes.build_compare_query(left=left_h, right=None)
    except routes.SoftwareCompareContractError:
        pass
    else:
        raise AssertionError("expected build_compare_query to reject single handle")
    try:
        routes.build_compare_query(left=left_h, right=left_h)
    except routes.SoftwareCompareContractError:
        pass
    else:
        raise AssertionError("expected build_compare_query to reject identical handles")


def test_handles_are_opaque_and_stable():
    fixture = _fixture()
    left_h = routes.release_handle(fixture["left_release_id"])
    right_h = routes.release_handle(fixture["right_release_id"])
    assert routes.RELEASE_HANDLE_PATTERN.fullmatch(left_h)
    assert routes.RELEASE_HANDLE_PATTERN.fullmatch(right_h)
    assert left_h == routes.release_handle(fixture["left_release_id"])
    assert left_h != right_h
    assert fixture["left_release_id"] not in left_h
    assert shell_security.private_value_kind(left_h) is None


def test_shared_plane_rejects_tenant_context():
    for route in routes.ROUTE_SPECS:
        assert routes.assert_shared_plane(route, None) is None
        try:
            routes.assert_shared_plane(route, TENANT_A)
        except shell_security.ShellSecurityError as exc:
            assert exc.code == "tenant_context_on_shared_catalog"
        else:
            raise AssertionError(f"{route.name}: expected tenant rejection")


def test_state_cases_and_threshold():
    fixture = _fixture()
    for case in fixture["states"]:
        state = model.software_compare_state(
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

    assert model.software_compare_state(elapsed_ms=1499)["status"] == "loading"
    assert model.software_compare_state(elapsed_ms=1500)["status"] == "slow"
    try:
        model.software_compare_state(http_status=True)
    except model.SoftwareCompareModelError:
        pass
    else:
        raise AssertionError("boolean http_status must be rejected")


def test_comparison_fixture_cases():
    fixture = _fixture()
    store = _store()
    for case in fixture["comparisons"]:
        if case["source"] == "api":
            left_doc = _serve(store, _release_path(case["left_id"])).document
            right_doc = _serve(store, _release_path(case["right_id"])).document
        else:
            left_doc = case["left"]
            right_doc = case["right"]
        card = model.build_release_comparison(
            left_doc,
            right_doc,
            platform=case.get("platform"),
            package_type=case.get("package_type"),
        )
        assert card["collection"] == "software_catalog"
        assert card["unit_data"] == "excluded"
        assert card["counts"] == "catalog_only"
        for key, expected_val in case["expected"].items():
            assert _extract_comparison_metric(card, key) == expected_val, (
                case["id"],
                key,
            )


def test_native_version_semantics_and_incomparability():
    # Debian epoch wins over higher upstream version without coercion
    base_ev = [{"source": "synthetic-apt", "locator": "Packages", "rights": "synthetic", "retrieved_at": "2026-01-01T00:00:00Z"}]
    deb_epoch = {
        "release": {
            "id": "uad-sw-rel:synth-deb-epoch",
            "product_id": "uad-sw-prod:synth-deb",
            "edition_id": "uad-sw-ed:synth-deb-main",
            "version_raw": "1:1.2.3-1",
            "version_scheme": "deb",
            "version_state": "comparable",
            "evidence": base_ev,
        },
        "packages": [],
        "license_claims": [],
    }
    deb_no_epoch = {
        "release": {
            "id": "uad-sw-rel:synth-deb-no-epoch",
            "product_id": "uad-sw-prod:synth-deb",
            "edition_id": "uad-sw-ed:synth-deb-main",
            "version_raw": "2.0.0-1",
            "version_scheme": "deb",
            "version_state": "comparable",
            "evidence": base_ev,
        },
        "packages": [],
        "license_claims": [],
    }
    res = model.build_release_comparison(deb_epoch, deb_no_epoch)
    vc = res["version_comparison"]
    assert vc["comparison_state"] == "comparable"
    assert vc["ordering"] == 1
    assert vc["outcome"] == "newer"
    assert vc["epoch_involved"] is True
    assert vc["left"]["raw"] == "1:1.2.3-1"
    assert vc["coerced"] is False

    # Opaque versions: equal raw -> equal_raw (ordering 0, comparable False), different raw -> incomparable
    opaque_a = {
        "release": {
            "id": "uad-sw-rel:synth-opaque-a",
            "product_id": "uad-sw-prod:synth-opaque",
            "edition_id": None,
            "version_raw": "nightly-20260101",
            "version_scheme": "opaque",
            "version_state": "opaque",
            "evidence": base_ev,
        },
        "packages": [],
        "license_claims": [],
    }
    opaque_b = copy.deepcopy(opaque_a)
    opaque_b["release"]["id"] = "uad-sw-rel:synth-opaque-b"
    eq_opaque = model.build_release_comparison(opaque_a, opaque_b)
    assert eq_opaque["version_comparison"]["comparison_state"] == "opaque"
    assert eq_opaque["version_comparison"]["comparable"] is False
    assert eq_opaque["version_comparison"]["ordering"] == 0
    assert eq_opaque["version_comparison"]["outcome"] == "equal_raw"
    assert eq_opaque["track_comparison"]["track_status"] == "unassigned"
    assert eq_opaque["track_comparison"]["same_track"] is False

    opaque_c = copy.deepcopy(opaque_b)
    opaque_c["release"]["version_raw"] = "nightly-20260102"
    diff_opaque = model.build_release_comparison(opaque_a, opaque_c)
    assert diff_opaque["version_comparison"]["comparison_state"] == "opaque"
    assert diff_opaque["version_comparison"]["ordering"] is None
    assert diff_opaque["version_comparison"]["outcome"] == "incomparable"

    # Unparseable SemVer is never coerced
    bad_semver = {
        "release": {
            "id": "uad-sw-rel:synth-bad-semver",
            "product_id": "uad-sw-prod:synth-sem",
            "edition_id": "uad-sw-ed:synth-sem-main",
            "version_raw": "01.2.3",
            "version_scheme": "semver",
            "version_state": "unparseable",
            "evidence": base_ev,
        },
        "packages": [],
        "license_claims": [],
    }
    good_semver = copy.deepcopy(bad_semver)
    good_semver["release"]["id"] = "uad-sw-rel:synth-good-semver"
    good_semver["release"]["version_raw"] = "1.2.3"
    good_semver["release"]["version_state"] = "comparable"
    unparseable = model.build_release_comparison(bad_semver, good_semver)
    assert unparseable["version_comparison"]["comparison_state"] == "unparseable"
    assert unparseable["version_comparison"]["comparable"] is False
    assert unparseable["version_comparison"]["ordering"] is None
    assert unparseable["version_comparison"]["outcome"] == "incomparable"
    assert "unparseable_version" in unparseable["incomparable_reasons"]

    # Different products stay distinct
    diff_prod = model.build_release_comparison(deb_epoch, good_semver)
    assert diff_prod["track_comparison"]["same_product"] is False
    assert diff_prod["track_comparison"]["track_status"] == "different_products"
    assert diff_prod["track_comparison"]["cross_track"] is True


def test_license_and_feature_validation_rules():
    base_ev = [{"source": "synthetic-src", "locator": "doc", "rights": "cleared", "retrieved_at": "2026-01-01T00:00:00Z"}]
    left = {
        "release": {
            "id": "uad-sw-rel:synth-lic-a",
            "product_id": "uad-sw-prod:synth-lic",
            "edition_id": "uad-sw-ed:synth-lic-main",
            "version_raw": "1.0.0",
            "version_scheme": "semver",
            "version_state": "comparable",
            "evidence": base_ev,
        },
        "features": {
            "fips_mode": {"status": "verified", "value": False, "evidence": base_ev},
        },
        "packages": [],
        "license_claims": [
            {
                "id": "uad-sw-lic:a",
                "subject_id": "uad-sw-rel:synth-lic-a",
                "status": "resolved",
                "spdx_expression": "MIT",
                "redistribution": "allowed_with_notices",
                "current": True,
                "flags": {"license_unknown": False, "license_incompatible": False, "redistribution_blocked": False},
                "evidence": base_ev,
            }
        ],
    }
    right = copy.deepcopy(left)
    right["release"]["id"] = "uad-sw-rel:synth-lic-b"
    right["release"]["version_raw"] = "2.0.0"
    right["features"]["fips_mode"]["value"] = True
    right["license_claims"][0]["id"] = "uad-sw-lic:b"
    right["license_claims"][0]["subject_id"] = "uad-sw-rel:synth-lic-b"
    right["license_claims"][0]["spdx_expression"] = "Apache-2.0"

    card = model.build_release_comparison(left, right)
    assert card["license_comparison"]["outcome"] == "changed"
    assert card["feature_comparison"]["summary"]["state"] == "verified"
    assert card["feature_comparison"]["summary"]["different"] == 1
    assert card["evidence_comparison"]["all_verified"] is True

    # Invalid verified feature (missing verified rights) fails closed
    bad_feat = copy.deepcopy(left)
    bad_feat["features"]["fips_mode"]["evidence"] = [
        {"source": "synthetic-src", "locator": "doc", "rights": "unknown", "retrieved_at": "2026-01-01T00:00:00Z"}
    ]
    try:
        model.build_release_comparison(bad_feat, right)
    except model.SoftwareCompareModelError:
        pass
    else:
        raise AssertionError("verified feature with unknown rights must fail")

    # Unknown feature with non-null value fails closed
    bad_unknown = copy.deepcopy(left)
    bad_unknown["features"]["fips_mode"] = {"status": "unknown", "value": True, "evidence": []}
    try:
        model.build_release_comparison(bad_unknown, right)
    except model.SoftwareCompareModelError:
        pass
    else:
        raise AssertionError("unknown feature with non-null value must fail")


def test_negative_cases_and_no_unit_or_install_data():
    fixture = _fixture()
    store = _store()
    base_left = _serve(store, _release_path(fixture["left_release_id"])).document
    base_right = _serve(store, _release_path(fixture["right_release_id"])).document

    clean_card = model.build_release_comparison(base_left, base_right)
    serialized = json.dumps(clean_card).lower()
    for token in (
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
        TENANT_A,
    ):
        assert token not in serialized, token

    for case in fixture["negative_cases"]:
        mut = case["mutation"]
        doc = copy.deepcopy(base_left)
        if mut == "serial_number":
            doc["serial_number"] = "EXAMPLE-NOT-A-SERIAL"
            expect_exc = catalog_api.CatalogLeakError
        elif mut == "installation_id":
            doc["release"]["installation_id"] = "0ff65684-8a0f-45bd-ab89-9d42a939e16a"
            expect_exc = catalog_api.CatalogLeakError
        elif mut == "hosts_count":
            try:
                model.assert_compare_safe({"hosts_count": 3})
            except shell_security.ShellSecurityError as exc:
                assert exc.code == "installation_count_exposed", case["id"]
                continue
            raise AssertionError("expected installation_count_exposed")
        elif mut == "missing_evidence":
            doc["release"]["evidence"] = []
            expect_exc = model.SoftwareCompareModelError
        elif mut == "not_cleared_rights":
            doc["release"]["evidence"][0]["rights"] = "not_cleared"
            expect_exc = model.SoftwareCompareModelError
        elif mut == "bad_license_flags":
            doc["license_claims"][0]["flags"]["license_unknown"] = False
            expect_exc = model.SoftwareCompareModelError
        else:
            raise AssertionError(f"unknown mutation {mut!r}")

        try:
            model.build_release_comparison(doc, base_right)
        except expect_exc:
            pass
        else:
            raise AssertionError(f"{case['id']}: expected {expect_exc.__name__}")


def test_a11y_semantics():
    fixture = _fixture()
    contract = model.a11y_contract()
    assert contract["page_heading"] == {
        "level": 1,
        "id": "software-compare-heading",
        "text": "Compare software releases",
    }
    assert contract["section_heading_level"] == 2
    assert contract["detail_heading_level"] == 3
    assert contract["skip_link"]["first_focusable"] is True
    assert {r["aria_live"] for r in contract["live_regions"]} == {"polite", "assertive"}
    assert {"4.1.3", "2.4.1", "1.3.1"} <= set(contract["wcag_criteria"])
    assert contract["target_size_px"] == 44
    assert contract["table_semantics"] == {"role": "table"}

    store = _store()
    left_doc = _serve(store, _release_path(fixture["left_release_id"])).document
    right_doc = _serve(store, _release_path(fixture["right_release_id"])).document
    card = model.build_release_comparison(left_doc, right_doc)
    assert card["a11y"]["page_heading"]["level"] == 1
    assert card["a11y"]["heading"]["level"] == 2
    assert card["a11y"]["comparison_table"]["role"] == "table"
    assert card["a11y"]["feature_list"]["role"] == "list"
    assert len(card["a11y"]["tab_order"]) >= 2


def test_load_fixture_rejects_invalid():
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / "fixture.json"
        path.write_text(json.dumps({"synthetic": False}), encoding="utf-8")
        try:
            model.load_fixture(path)
        except model.SoftwareCompareModelError:
            pass
        else:
            raise AssertionError("expected SoftwareCompareModelError for non-synthetic fixture")


def test_document_matches_contract():
    fixture = _fixture()
    text = DOC_PATH.read_text(encoding="utf-8")
    assert _block(text, "ROUTE TABLE") == routes.render_route_table()
    assert _block(text, "CASE TABLE") == model.render_case_table(fixture)
