"""Offline contract tests for UAD-E15-WP07-T01-ST01 (#1121).

Exercises every synthetic fixture case and negative control at
``tests/fixtures/uad/e15/software/browse/`` against the parent T01 modules
(``apps/dashboard/software/browse/software_browse_model.py`` and
``software_browse_routes.py``), covering duplicate publisher names, missing
license, platform-ecosystem mismatch, edition/release/package separation,
URL-safe opaque handle routing, shared-plane tenant isolation, WCAG 2.2 AA
semantics, and fail-closed unit/leak/count guards. Python 3.12+ stdlib only,
100% offline, synthetic data only.
"""

from __future__ import annotations

import copy
import json
from pathlib import Path
import sys
import tempfile
from urllib.parse import quote

import pytest

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from apps.dashboard.architecture.shell import dashboard_a11y as shell_a11y  # noqa: E402
from apps.dashboard.architecture.shell import dashboard_security as shell_security  # noqa: E402
from apps.dashboard.software.browse import software_browse_model as model  # noqa: E402
from apps.dashboard.software.browse import software_browse_routes as routes  # noqa: E402
from services.api.architecture.contracts import boundaries, request_context  # noqa: E402
from services.api.catalog.software import software_catalog_api as catalog_api  # noqa: E402

FIXTURE_DIR = ROOT / "tests" / "fixtures" / "uad" / "e15" / "software" / "browse"
BROWSE_FIXTURE_PATH = FIXTURE_DIR / "fixtures.json"
CASES_PATH = FIXTURE_DIR / "cases.json"
CONTROLS_PATH = FIXTURE_DIR / "negative-controls.json"
README_PATH = FIXTURE_DIR / "README.md"
CONTRACT_DOC_PATH = ROOT / "docs" / "architecture" / "contracts" / "e15-07-software-browse.md"

SECRET = b"synthetic-e15-software-browse-cursor-key"
FORBIDDEN_OUTPUT_TOKENS = (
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
    "install_path",
    "hosts_count",
    "host_count",
    "installed_count",
    "installation_count",
    "install_count",
    "device_count",
    "raw_value",
    "raw_payload",
    "15941709-aeca-49bd-bad5-7bda6f21a620",
    "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
)

BROWSE_FIXTURE = model.load_fixture(BROWSE_FIXTURE_PATH)
CASES_DATA = json.loads(CASES_PATH.read_text(encoding="utf-8"))
CONTROLS_DATA = json.loads(CONTROLS_PATH.read_text(encoding="utf-8"))

NOW = CASES_DATA["now"]
REQUEST_ID = CASES_DATA["request_id"]
CONTROLS = CONTROLS_DATA["controls"]


def _store(catalog: dict | None = None) -> catalog_api.SoftwareCatalogStore:
    if catalog is None:
        catalog = CASES_DATA["catalog"]
    return catalog_api.SoftwareCatalogStore(catalog)


def _api_fixture_store() -> catalog_api.SoftwareCatalogStore:
    api_path = ROOT / BROWSE_FIXTURE["api_fixture"]
    return catalog_api.SoftwareCatalogStore(catalog_api.load_fixture(api_path)["catalog"])


def _serve(
    store: catalog_api.SoftwareCatalogStore,
    path: str,
    query: str | dict | None = None,
) -> catalog_api.CatalogResponse:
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


def _product_api_path(product_id: str) -> str:
    return catalog_api.BASE_PATH + "/products/" + quote(product_id, safe="")


def _release_api_path(release_id: str) -> str:
    return catalog_api.BASE_PATH + "/releases/" + quote(release_id, safe="")


_PACKAGES_API_PATH = catalog_api.BASE_PATH + "/packages"


def _control_by_id(control_id: str) -> dict:
    return next(ctrl for ctrl in CONTROLS if ctrl["control_id"] == control_id)


def _set_nested(document: dict, path: list[str | int], value: object) -> dict:
    target = copy.deepcopy(document)
    cursor: object = target
    for step in path[:-1]:
        cursor = cursor[step]  # type: ignore[index]
    cursor[path[-1]] = value  # type: ignore[index]
    return target


def _assert_no_unit_or_count_leak(payload: object, label: str) -> None:
    serialized = json.dumps(payload).lower()
    for token in FORBIDDEN_OUTPUT_TOKENS:
        assert token not in serialized, f"{label}: leaked token {token!r}"
    catalog_api.assert_no_unit_data(payload)
    shell_security.assert_no_private_keys(payload, label)


def test_fixture_layout_and_synthetic_labeling() -> None:
    assert FIXTURE_DIR.is_dir()
    assert README_PATH.is_file()
    assert BROWSE_FIXTURE_PATH.is_file()
    assert CASES_PATH.is_file()
    assert CONTROLS_PATH.is_file()
    assert CONTRACT_DOC_PATH.is_file()
    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()
    assert not (FIXTURE_DIR / "__init__.py").exists()

    assert BROWSE_FIXTURE["synthetic"] is True
    assert "synthetic" in BROWSE_FIXTURE["description"].lower()

    for data in (CASES_DATA, CONTROLS_DATA):
        assert data["issue"] == 1121
        assert data["work_item"] == "UAD-E15-WP07-T01-ST01"
        assert data["parent_work_item"] == "UAD-E15-WP07-T01"
        assert data["synthetic"] is True
        assert data["synthetic_only"] is True
        assert data["contains_real_pii_or_serials"] is False

    for group_name in ("route_cases", "query_cases", "state_cases", "card_cases"):
        group = CASES_DATA[group_name]
        assert group, group_name
        assert all(case.get("synthetic") is True and case["id"] for case in group)
        assert len({case["id"] for case in group}) == len(group), group_name

    assert all(ctrl.get("synthetic") is True and ctrl["control_id"] for ctrl in CONTROLS)
    assert len({ctrl["control_id"] for ctrl in CONTROLS}) == len(CONTROLS)

    required_card_categories = {
        "duplicate_publisher_names",
        "missing_license",
        "platform_mismatch",
        "package_ecosystems_and_licenses",
        "editions_and_releases",
        "list_view",
    }
    assert required_card_categories <= {case["category"] for case in CASES_DATA["card_cases"]}

    store = _store()
    assert len(CASES_DATA["catalog"]["publishers"]) == 3
    for pub in CASES_DATA["catalog"]["publishers"]:
        assert store.publisher(pub["id"]) is not None
    assert len(store.products()) == 3
    assert len(store.releases()) == 5
    assert len(store.packages()) == 10


def test_browse_fixture_runs_against_parent_harness() -> None:
    store = _api_fixture_store()
    for case in BROWSE_FIXTURE["routes"]:
        path = (
            case["path"]
            .replace("{product_handle}", routes.product_handle(BROWSE_FIXTURE["product_id"]))
            .replace("{release_handle}", routes.release_handle(BROWSE_FIXTURE["release_id"]))
            .replace("{package_handle}", routes.package_handle(BROWSE_FIXTURE["package_purl"]))
        )
        expected = case["expected"]
        try:
            match = routes.match_browse_route(path)
        except shell_security.ShellSecurityError as exc:
            assert expected.get("error") == exc.code, case["id"]
        except routes.SoftwareBrowseContractError:
            assert expected.get("error") == "contract", case["id"]
        else:
            if expected.get("match") is False:
                assert match is None, case["id"]
            else:
                assert match is not None, case["id"]
                assert match.route.name == expected["route"], case["id"]
                assert (match.handle is not None) is expected["handle"], case["id"]

    for case in BROWSE_FIXTURE["query_states"]:
        expected = case["expected"]
        if expected.get("valid"):
            parsed = routes.parse_browse_query(case["query"], route_name=case["route"])
            assert routes.build_browse_query(**parsed) == expected["canonical"], case["id"]
        else:
            try:
                routes.parse_browse_query(case["query"], route_name=case["route"])
            except shell_security.ShellSecurityError:
                assert expected["error"] == "private_value_in_url", case["id"]
            except routes.SoftwareBrowseContractError:
                assert expected["error"] == "contract", case["id"]
            else:
                raise AssertionError(f"{case['id']}: expected query rejection")

    for case in BROWSE_FIXTURE["states"]:
        state = model.software_browse_state(
            http_status=case.get("http_status"),
            document=case.get("document"),
            elapsed_ms=case.get("elapsed_ms", 0),
        )
        assert state["status"] == case["expected"]["status"], case["id"]

    for case in BROWSE_FIXTURE["cards"]:
        expected = case["expected"]
        if case["kind"] == "product":
            resp = _serve(store, _product_api_path(BROWSE_FIXTURE[case["subject"]]))
            assert resp.http_status == 200
            card = model.build_product_card(resp.document)
            assert len(card["editions"]) == expected["editions"]
            assert len(card["releases"]) == expected["releases"]
            assert card["channel_summary"]["same_version_in_multiple_editions"] is expected[
                "same_version_multiple_editions"
            ]
        elif case["kind"] == "release":
            params = (
                routes.parse_browse_query(case.get("query"), route_name="release-detail")
                if case.get("query")
                else {}
            )
            resp = _serve(store, _release_api_path(BROWSE_FIXTURE[case["subject"]]))
            assert resp.http_status == 200
            card = model.build_release_card(resp.document, **params)
            assert len(card["packages"]) == expected["packages"]
        elif case["kind"] == "package":
            resp = _serve(store, _PACKAGES_API_PATH, query={"purl": BROWSE_FIXTURE[case["subject"]]})
            assert resp.http_status == 200
            card = model.build_package_card(resp.document)
            assert card["package"]["ecosystem"] == expected["ecosystem"]
        else:
            resp = _serve(store, catalog_api.BASE_PATH + "/products", query=case["query"] or None)
            assert resp.http_status == 200
            view = model.build_software_list(resp.document)
            assert len(view["cards"]) == expected["cards"]
            assert view["state"] == expected["state"]

    base_dataset = catalog_api.load_fixture(ROOT / BROWSE_FIXTURE["api_fixture"])["catalog"]
    for case in BROWSE_FIXTURE["dataset_cases"]:
        patched = catalog_api.CATALOG_MODEL.apply_patch(base_dataset, case["patch"])
        patched_store = catalog_api.SoftwareCatalogStore(patched)
        expected = case["expected"]
        if "product_cards" in expected:
            page = _serve(patched_store, catalog_api.BASE_PATH + "/products").document
            cards = [
                model.build_product_card(
                    _serve(patched_store, _product_api_path(item["id"])).document
                )
                for item in page["items"]
            ]
            assert len(cards) == expected["product_cards"]
            assert len({c["product"]["publisher_name"] for c in cards}) == 1
            assert len({c["product"]["publisher_id"] for c in cards}) == expected[
                "distinct_publisher_ids"
            ]
        elif "license_state" in expected:
            card = model.build_release_card(
                _serve(patched_store, _release_api_path(BROWSE_FIXTURE["release_id"])).document
            )
            assert card["license_summary"]["state"] == expected["license_state"]
            assert len(card["license_claims"]) == expected["license_claims"]
            assert card["license_summary"]["unknown"] is expected["license_unknown"]
        else:
            card = model.build_release_card(
                _serve(patched_store, _release_api_path(BROWSE_FIXTURE["release_id"])).document
            )
            mismatches = sum(
                1 for pkg in card["packages"] if pkg["platform_ecosystem_mismatch"]
            )
            assert mismatches == expected["mismatch_packages"]


@pytest.mark.parametrize(
    "case", CASES_DATA["route_cases"], ids=[c["id"] for c in CASES_DATA["route_cases"]]
)
def test_route_cases_and_opaque_handles(case: dict) -> None:
    path = case["path"]
    expected = case["expected"]
    subject_id = case.get("subject_id")
    if subject_id:
        if "{product_handle}" in path:
            handle = routes.product_handle(subject_id)
            path = path.replace("{product_handle}", handle)
            assert routes.PRODUCT_HANDLE_PATTERN.fullmatch(handle)
            assert handle == routes.product_handle(subject_id)
        if "{release_handle}" in path:
            handle = routes.release_handle(subject_id)
            path = path.replace("{release_handle}", handle)
            assert routes.RELEASE_HANDLE_PATTERN.fullmatch(handle)
            assert handle == routes.release_handle(subject_id)
        if "{package_handle}" in path:
            handle = routes.package_handle(subject_id)
            path = path.replace("{package_handle}", handle)
            assert routes.PACKAGE_HANDLE_PATTERN.fullmatch(handle)
            assert handle == routes.package_handle(subject_id)
        assert subject_id not in path

    match = routes.match_browse_route(path)
    if expected["match"] is False:
        assert match is None, case["id"]
        return

    assert match is not None, case["id"]
    assert match.route.name == expected["route"], case["id"]
    assert match.route.plane.value == expected["plane"], case["id"]
    assert (match.handle is not None) is expected["handle"], case["id"]
    if "normalized_path" in expected:
        assert match.path == expected["normalized_path"]
    if "handle_prefix" in expected:
        assert match.handle is not None
        assert match.handle.startswith(expected["handle_prefix"])
        assert shell_security.private_value_kind(match.handle) is None
    assert routes.assert_shared_plane(match.route, None) is None


@pytest.mark.parametrize(
    "case", CASES_DATA["query_cases"], ids=[c["id"] for c in CASES_DATA["query_cases"]]
)
def test_query_cases(case: dict) -> None:
    expected = case["expected"]
    parsed = routes.parse_browse_query(case["query"], route_name=case["route"])
    assert parsed == expected["parsed"], case["id"]
    assert routes.build_browse_query(**parsed) == expected["canonical"], case["id"]


@pytest.mark.parametrize(
    "case", CASES_DATA["state_cases"], ids=[c["id"] for c in CASES_DATA["state_cases"]]
)
def test_boundary_state_cases(case: dict) -> None:
    expected = case["expected"]
    state = model.software_browse_state(
        http_status=case.get("http_status"),
        document=case.get("document"),
        elapsed_ms=case.get("elapsed_ms", 0),
    )
    assert state["status"] == expected["status"], case["id"]
    assert state["aria_busy"] is expected["aria_busy"], case["id"]
    assert state["retryable"] is expected["retryable"], case["id"]
    assert state["aria"]["aria_live"] == expected["politeness"], case["id"]
    assert state["aria"]["role"] == expected["role"], case["id"]
    assert state["aria"]["aria_atomic"] is True, case["id"]
    assert state["aria"]["focus"] == expected["focus"], case["id"]
    if "code" in expected:
        assert state["code"] == expected["code"], case["id"]
    if "message" in expected:
        assert state["message"] == expected["message"], case["id"]
    _assert_no_unit_or_count_leak(state, case["id"])


@pytest.mark.parametrize(
    "case", CASES_DATA["card_cases"], ids=[c["id"] for c in CASES_DATA["card_cases"]]
)
def test_card_cases_editions_licenses_mismatches_and_lists(case: dict) -> None:
    store = _store()
    expected = case["expected"]

    if case["kind"] == "product":
        resp = _serve(store, _product_api_path(case["subject_id"]))
        assert resp.http_status == 200, case["id"]
        card = model.build_product_card(resp.document)
        _assert_no_unit_or_count_leak(card, case["id"])

        assert card["card_kind"] == expected["card_kind"]
        assert card["collection"] == expected["collection"]
        assert card["unit_data"] == expected["unit_data"]
        assert card["counts"] == expected["counts"]
        assert card["product"]["publisher_id"] == expected["publisher_id"]
        assert card["product"]["publisher_name"] == expected["publisher_name"]
        assert len(card["publishers"]) == expected["publishers"]
        assert len(card["editions"]) == expected["editions"]
        assert len(card["releases"]) == expected["releases"]
        assert (
            card["channel_summary"]["distinct_version_strings"]
            == expected["distinct_versions"]
        )
        assert (
            card["channel_summary"]["same_version_in_multiple_editions"]
            is expected["same_version_multiple_editions"]
        )
        unknown_date_ids = [
            rel["id"]
            for rel in card["releases"]
            if rel["release_date_status"] == "unknown"
        ]
        assert unknown_date_ids == expected["unknown_release_date_ids"]
        edition_ids = {edition["id"] for edition in card["editions"]}
        release_ids = {release["id"] for release in card["releases"]}
        assert not (edition_ids & release_ids)
        return

    if case["kind"] == "release":
        params = (
            routes.parse_browse_query(case["query"], route_name="release-detail")
            if case.get("query")
            else {}
        )
        resp = _serve(store, _release_api_path(case["subject_id"]))
        assert resp.http_status == 200, case["id"]
        card = model.build_release_card(resp.document, **params)
        _assert_no_unit_or_count_leak(card, case["id"])

        assert card["card_kind"] == expected["card_kind"]
        assert card["collection"] == expected["collection"]
        assert card["unit_data"] == expected["unit_data"]
        assert card["counts"] == expected["counts"]
        assert card["release"]["version"]["raw"] == expected["version_raw"]
        assert card["release"]["version"]["scheme"] == expected["version_scheme"]
        assert card["release"]["version"]["state"] == expected["version_state"]
        assert card["release"]["version"]["coerced"] is expected["version_coerced"]
        assert card["release"]["release_date_status"] == expected["release_date_status"]

        assert len(card["packages"]) == expected["packages"]
        assert card["filtered_out_packages"] == expected["filtered_out_packages"]
        assert (
            len({pkg["purl"]["type"] for pkg in card["packages"]})
            == expected["distinct_package_types"]
        )
        assert (
            len({pkg["ecosystem"] for pkg in card["packages"]})
            == expected["distinct_ecosystems"]
        )
        assert card["platform_summary"]["compatible"] == expected["platform_compatible"]
        assert card["platform_summary"]["incompatible"] == expected["platform_incompatible"]
        assert card["platform_summary"]["unknown"] == expected["platform_unknown"]

        mismatches = [
            pkg["id"] for pkg in card["packages"] if pkg["platform_ecosystem_mismatch"]
        ]
        assert len(mismatches) == expected["mismatch_packages"]
        if "mismatch_package_ids" in expected:
            assert sorted(mismatches) == sorted(expected["mismatch_package_ids"])

        assert len(card["license_claims"]) == expected["license_claims"]
        assert card["license_summary"]["state"] == expected["license_state"]
        assert card["license_summary"]["unknown"] is expected["license_unknown"]
        assert card["license_summary"]["incompatible"] is expected["license_incompatible"]
        if "current_claim_id" in expected:
            assert card["license_summary"]["current_claim_id"] == expected["current_claim_id"]
        if "caveat" in expected:
            assert card["license_summary"]["caveat"] == expected["caveat"]
        if "spdx_expressions" in expected:
            assert [c["spdx_expression"] for c in card["license_claims"]] == expected[
                "spdx_expressions"
            ]
        return

    if case["kind"] == "package":
        resp = _serve(store, _PACKAGES_API_PATH, query={"purl": case["subject_id"]})
        assert resp.http_status == 200, case["id"]
        card = model.build_package_card(resp.document)
        _assert_no_unit_or_count_leak(card, case["id"])

        assert card["card_kind"] == expected["card_kind"]
        assert card["collection"] == expected["collection"]
        assert card["unit_data"] == expected["unit_data"]
        assert card["counts"] == expected["counts"]
        pkg = card["package"]
        assert pkg["ecosystem"] == expected["ecosystem"]
        assert pkg["os"] == expected["os"]
        assert pkg["arch"] == expected["arch"]
        assert pkg["version_state_observed"] == expected["version_state"]
        assert pkg["version_state_conflict"] is expected["version_state_conflict"]
        assert (
            card["platform_ecosystem_mismatch"]
            is expected["platform_ecosystem_mismatch"]
        )
        return

    query = case["query"] or None
    resp = _serve(store, catalog_api.BASE_PATH + "/products", query=query)
    assert resp.http_status == 200, case["id"]
    view = model.build_software_list(resp.document)
    _assert_no_unit_or_count_leak(view, case["id"])

    assert view["state"] == expected["state"], case["id"]
    assert view["collection"] == expected["collection"], case["id"]
    assert view["unit_data"] == expected["unit_data"], case["id"]
    assert view["counts"] == expected["counts"], case["id"]
    assert len(view["cards"]) == expected["cards"], case["id"]
    assert bool(view["pagination"]["next_cursor"]) is expected["next_cursor"], case["id"]
    assert view["pagination"]["in_url"] is expected["pagination_in_url"], case["id"]
    assert view["a11y"]["tab_order"] == [c["handle"] for c in view["cards"]], case["id"]
    if "product_ids" in expected:
        assert [c["handle"] for c in view["cards"]] == [
            routes.product_handle(pid) for pid in expected["product_ids"]
        ]


def test_duplicate_publisher_names_stay_distinct_by_id() -> None:
    dup = CASES_DATA["duplicate_publisher_case"]
    store = _store()
    cards = [
        model.build_product_card(_serve(store, _product_api_path(pid)).document)
        for pid in dup["product_ids"]
    ]
    assert len(cards) == 2
    assert {card["product"]["publisher_name"] for card in cards} == {
        dup["shared_display_name"]
    }
    assert sorted(card["product"]["publisher_id"] for card in cards) == sorted(
        dup["publisher_ids"]
    )
    assert len({card["handle"] for card in cards}) == 2

    all_list = model.build_software_list(
        _serve(store, catalog_api.BASE_PATH + "/products").document
    )
    studio_cards = [
        card
        for card in all_list["cards"]
        if card["publisher_name"] == dup["shared_display_name"]
    ]
    assert len(studio_cards) == 2
    assert {card["handle"] for card in studio_cards} == {
        routes.product_handle(pid) for pid in dup["product_ids"]
    }


def test_keyboard_navigation_and_wcag_a11y_contract() -> None:
    expected = CASES_DATA["keyboard_and_a11y"]
    contract = model.a11y_contract()

    assert contract["page_heading"] == expected["page_heading"]
    assert contract["product_heading_level"] == expected["product_heading_level"]
    assert contract["detail_heading_level"] == expected["detail_heading_level"]
    assert contract["skip_link"] == expected["skip_link"]
    assert [lm["role"] for lm in contract["landmarks"]] == expected["landmark_roles"]
    main_landmark = next(lm for lm in contract["landmarks"] if lm["role"] == "main")
    assert main_landmark["id"] == expected["main_landmark_id"]
    assert contract["live_regions"] == expected["live_regions"]
    assert contract["list_semantics"] == expected["list_semantics"]
    assert contract["keyboard"] == expected["keyboard"]
    assert contract["target_size_px"] == expected["target_size_px"]
    assert contract["breakpoints_px"] == expected["breakpoints_px"]
    assert contract["non_color_only"] is expected["non_color_only"]
    assert contract["wcag_criteria"] == expected["wcag_criteria"]

    shell_compatible = {
        **contract,
        "status_politeness": dict(shell_a11y.STATUS_POLITENESS),
        "focus_targets": dict(shell_a11y.FOCUS_TARGETS),
    }
    assert shell_a11y.validate_a11y_contract(shell_compatible) == ()


def test_negative_control_route_private_values_and_contract() -> None:
    ctrl = _control_by_id("NC-SW-BROWSE-001-ROUTE-PRIVATE-VALUES-AND-CONTRACT")
    for entry in ctrl["route_cases"]:
        if entry["expected_error"] == "private_value_in_url":
            with pytest.raises(shell_security.ShellSecurityError) as exc_info:
                routes.match_browse_route(entry["path"])
            assert exc_info.value.code == "private_value_in_url", entry["case_id"]
        else:
            with pytest.raises(routes.SoftwareBrowseContractError):
                routes.match_browse_route(entry["path"])

    for bad_input in ctrl["empty_handle_inputs"]:
        with pytest.raises(routes.SoftwareBrowseContractError):
            routes.product_handle(bad_input)  # type: ignore[arg-type]
        with pytest.raises(routes.SoftwareBrowseContractError):
            routes.release_handle(bad_input)  # type: ignore[arg-type]
        with pytest.raises(routes.SoftwareBrowseContractError):
            routes.package_handle(bad_input)  # type: ignore[arg-type]


def test_negative_control_shared_plane_and_query_rejections() -> None:
    ctrl = _control_by_id("NC-SW-BROWSE-002-SHARED-PLANE-AND-QUERY-REJECTIONS")
    tenant_id = ctrl["tenant_id"]

    for route in routes.ROUTE_SPECS:
        with pytest.raises(shell_security.ShellSecurityError) as exc_info:
            routes.assert_shared_plane(route, tenant_id)
        assert exc_info.value.code == "tenant_context_on_shared_catalog"

    bad_plane_route = routes.BrowseRouteSpec(
        "private-route",
        "/devices",
        catalog_api.request_context.Plane.PRIVATE_USER_DEVICE,
        "Private",
    )
    with pytest.raises(routes.SoftwareBrowseContractError):
        routes.assert_shared_plane(bad_plane_route, None)

    for entry in ctrl["query_cases"]:
        if entry["expected_error"] == "private_value_in_url":
            with pytest.raises(shell_security.ShellSecurityError) as exc_info:
                routes.parse_browse_query(entry["query"], route_name=entry["route"])
            assert exc_info.value.code == "private_value_in_url", entry["case_id"]
        else:
            with pytest.raises(routes.SoftwareBrowseContractError):
                routes.parse_browse_query(entry["query"], route_name=entry["route"])

    with pytest.raises(routes.SoftwareBrowseContractError):
        routes.parse_browse_query(123, route_name="release-detail")  # type: ignore[arg-type]

    for bad_build in ctrl["invalid_build_queries"]:
        with pytest.raises(routes.SoftwareBrowseContractError):
            routes.build_browse_query(
                platform=bad_build["platform"], package_type=bad_build["package_type"]
            )


def test_negative_control_unit_data_counts_and_key_leaks() -> None:
    ctrl = _control_by_id("NC-SW-BROWSE-003-UNIT-DATA-COUNTS-AND-KEY-LEAKS")
    store = _store()
    product_detail = _serve(
        store, _product_api_path("uad-sw-prod:synthetic-studio/alpha-suite")
    ).document
    release_detail = _serve(
        store, _release_api_path("uad-sw-rel:alpha-suite-community-3.2.0")
    ).document
    package_doc = _serve(
        store, _PACKAGES_API_PATH, query={"purl": "pkg:pypi/alpha-suite@3.2.0"}
    ).document
    product_list = _serve(store, catalog_api.BASE_PATH + "/products").document

    targets = {
        "product_detail": (product_detail, model.build_product_card),
        "release_detail": (release_detail, model.build_release_card),
        "package_doc": (package_doc, model.build_package_card),
        "product_list": (product_list, model.build_software_list),
    }

    for entry in ctrl["catalog_leak_mutations"]:
        base_doc, builder = targets[entry["target"]]
        mutated = _set_nested(base_doc, entry["path"], entry["value"])
        with pytest.raises(catalog_api.CatalogLeakError):
            builder(mutated)

    for entry in ctrl["card_security_mutations"]:
        if entry["expected_exception"] == "CatalogLeakError":
            with pytest.raises(catalog_api.CatalogLeakError) as leak_exc:
                model.assert_card_safe(entry["payload"])
            assert entry["expected_code"] in str(leak_exc.value), entry["case_id"]
        else:
            with pytest.raises(shell_security.ShellSecurityError) as exc_info:
                model.assert_card_safe(entry["payload"])
            assert exc_info.value.code == entry["expected_code"], entry["case_id"]


def test_negative_control_model_license_and_evidence_integrity() -> None:
    ctrl = _control_by_id("NC-SW-BROWSE-004-MODEL-LICENSE-AND-EVIDENCE-INTEGRITY")
    store = _store()
    product_detail = _serve(
        store, _product_api_path("uad-sw-prod:synthetic-studio/alpha-suite")
    ).document
    release_detail = _serve(
        store, _release_api_path("uad-sw-rel:alpha-suite-community-3.2.0")
    ).document
    package_doc = _serve(
        store, _PACKAGES_API_PATH, query={"purl": "pkg:pypi/alpha-suite@3.2.0"}
    ).document

    targets = {
        "product_detail": (product_detail, model.build_product_card),
        "release_detail": (release_detail, model.build_release_card),
        "package_doc": (package_doc, model.build_package_card),
    }

    for entry in ctrl["model_rejections"]:
        base_doc, builder = targets[entry["target"]]
        mutated = _set_nested(base_doc, entry["path"], entry["value"])
        with pytest.raises(model.SoftwareBrowseModelError) as exc_info:
            builder(mutated)
        assert entry["expected_substring"] in str(exc_info.value).lower(), entry["case_id"]

    with pytest.raises(model.SoftwareBrowseModelError):
        model.build_product_card({})
    with pytest.raises(model.SoftwareBrowseModelError):
        model.build_release_card({})
    with pytest.raises(model.SoftwareBrowseModelError):
        model.build_package_card({})
    with pytest.raises(model.SoftwareBrowseModelError):
        model.build_software_list({})
    with pytest.raises(model.SoftwareBrowseModelError):
        model.software_browse_state(http_status=True)  # type: ignore[arg-type]
    with pytest.raises(model.SoftwareBrowseModelError):
        model._state("nonexistent", "safe message")
    with pytest.raises(shell_security.ShellSecurityError) as exc_info:
        model._state("error", "leak synthetic@example.invalid")
    assert exc_info.value.code == "private_value_in_message"

    leak_check = ctrl["raw_server_error_leak_check"]
    state = model.software_browse_state(
        http_status=leak_check["http_status"],
        document=leak_check["document"],
    )
    serialized = json.dumps(state).lower()
    for token in leak_check["forbidden_tokens"]:
        assert token not in serialized


def test_negative_control_dataset_validation_and_loader_guards() -> None:
    ctrl = _control_by_id("NC-SW-BROWSE-005-DATASET-VALIDATION-AND-LOADER-GUARDS")
    base_catalog = CASES_DATA["catalog"]

    for entry in ctrl["dataset_rejections"]:
        patched = catalog_api.CATALOG_MODEL.apply_patch(base_catalog, entry["patch"])
        with pytest.raises(catalog_api.CatalogAPIError) as exc_info:
            catalog_api.SoftwareCatalogStore(patched)
        assert entry["expected_error"] in str(exc_info.value), entry["case_id"]

    with tempfile.TemporaryDirectory() as directory:
        tmp = Path(directory)
        for entry in ctrl["loader_mutations"]:
            payload = copy.deepcopy(BROWSE_FIXTURE)
            field = entry["field"]
            op = entry["op"]
            if op == "set":
                payload[field] = entry["value"]
            elif op == "delete":
                del payload[field]
            elif op == "duplicate_first_id":
                payload[field][1]["id"] = payload[field][0]["id"]
            elif op == "non_string_first_id":
                payload[field][0]["id"] = 42
            bad_path = tmp / f"{entry['case_id']}.json"
            bad_path.write_text(json.dumps(payload), encoding="utf-8")
            with pytest.raises(model.SoftwareBrowseModelError):
                model.load_fixture(bad_path)

        invalid_json = tmp / "invalid.json"
        invalid_json.write_text("{not-json", encoding="utf-8")
        with pytest.raises(model.SoftwareBrowseModelError):
            model.load_fixture(invalid_json)

        with pytest.raises(model.SoftwareBrowseModelError):
            model.load_fixture(tmp / "does-not-exist.json")
