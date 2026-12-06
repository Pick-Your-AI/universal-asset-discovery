"""Tests for the shared-plane software catalog browse view (UAD-E15-WP07-T01).

Stdlib-only; runs under the repository's pytest command. Catalog data comes
from the synthetic E13-10 fixture; no device, tenant or installation record is
used.
"""

from __future__ import annotations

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
from apps.dashboard.software.browse import software_browse_model as model  # noqa: E402
from apps.dashboard.software.browse import software_browse_routes as routes  # noqa: E402

API_FIXTURE_PATH = ROOT / "services/api/catalog/software/fixtures.json"
FIXTURE_PATH = HERE / "fixtures.json"
DOC_PATH = ROOT / "docs/architecture/contracts/e15-07-software-browse.md"
SECRET = b"synthetic-software-browse-cursor-key"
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


def _product_path(product_id):
    return catalog_api.BASE_PATH + "/products/" + quote(product_id, safe="")


def _release_path(release_id):
    return catalog_api.BASE_PATH + "/releases/" + quote(release_id, safe="")


_PACKAGES_PATH = catalog_api.BASE_PATH + "/packages"


def _block(text, name):
    begin, end = f"<!-- BEGIN {name} -->", f"<!-- END {name} -->"
    assert text.count(begin) == 1 and text.count(end) == 1, name
    return text.split(begin, 1)[1].split(end, 1)[0].strip("\n")


def test_api_dependency_fixture_is_available():
    assert API_FIXTURE_PATH.is_file()
    store = _store()
    assert len(store.products()) == 1
    assert len(store.releases()) == 3


def test_route_cases():
    fixture = _fixture()
    for case in fixture["routes"]:
        path = (
            case["path"]
            .replace("{product_handle}", routes.product_handle(fixture["product_id"]))
            .replace("{release_handle}", routes.release_handle(fixture["release_id"]))
            .replace("{package_handle}", routes.package_handle(fixture["package_purl"]))
        )
        expected = case["expected"]
        try:
            match = routes.match_browse_route(path)
        except shell_security.ShellSecurityError as exc:
            assert expected.get("error") == "private_value_in_url", case["id"]
            assert exc.code == "private_value_in_url", case["id"]
        except routes.SoftwareBrowseContractError:
            assert expected.get("error") == "contract", case["id"]
        else:
            if expected.get("match") is False:
                assert match is None, case["id"]
                continue
            assert match is not None, case["id"]
            assert match.route.name == expected["route"], case["id"]
            assert (match.handle is not None) is expected["handle"], case["id"]


def test_query_state_cases():
    fixture = _fixture()
    for case in fixture["query_states"]:
        expected = case["expected"]
        if expected.get("valid"):
            parsed = routes.parse_browse_query(case["query"], route_name=case["route"])
            assert routes.build_browse_query(**parsed) == expected["canonical"], case[
                "id"
            ]
        else:
            try:
                routes.parse_browse_query(case["query"], route_name=case["route"])
            except shell_security.ShellSecurityError:
                assert expected["error"] == "private_value_in_url", case["id"]
            except routes.SoftwareBrowseContractError:
                assert expected["error"] == "contract", case["id"]
            else:
                raise AssertionError(f"{case['id']}: expected a rejection")


def test_handles_are_opaque_and_stable():
    fixture = _fixture()
    handle = routes.product_handle(fixture["product_id"])
    assert routes.PRODUCT_HANDLE_PATTERN.fullmatch(handle)
    assert handle == routes.product_handle(fixture["product_id"])
    assert handle != routes.product_handle("uad-sw-prod:other")
    assert fixture["product_id"] not in handle
    assert shell_security.private_value_kind(handle) is None
    assert routes.RELEASE_HANDLE_PATTERN.fullmatch(
        routes.release_handle(fixture["release_id"])
    )
    assert routes.PACKAGE_HANDLE_PATTERN.fullmatch(
        routes.package_handle(fixture["package_purl"])
    )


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
        state = model.software_browse_state(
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


def _product_value(card, key):
    getters = {
        "editions": lambda value: len(value["editions"]),
        "releases": lambda value: len(value["releases"]),
        "distinct_versions": lambda value: value["channel_summary"][
            "distinct_version_strings"
        ],
        "same_version_multiple_editions": lambda value: value["channel_summary"][
            "same_version_in_multiple_editions"
        ],
        "publishers": lambda value: len(value["publishers"]),
    }
    return getters[key](card)


def _release_value(card, key):
    getters = {
        "packages": lambda value: len(value["packages"]),
        "distinct_package_types": lambda value: len(
            {package["purl"]["type"] for package in value["packages"]}
        ),
        "distinct_ecosystems": lambda value: len(
            {package["ecosystem"] for package in value["packages"]}
        ),
        "platform_unknown": lambda value: value["platform_summary"]["unknown"],
        "platform_compatible": lambda value: value["platform_summary"]["compatible"],
        "platform_incompatible": lambda value: value["platform_summary"][
            "incompatible"
        ],
        "filtered_out_packages": lambda value: value["filtered_out_packages"],
        "license_claims": lambda value: len(value["license_claims"]),
        "license_unknown": lambda value: value["license_summary"]["unknown"],
        "license_incompatible": lambda value: value["license_summary"]["incompatible"],
    }
    return getters[key](card)


def _package_value(card, key):
    package = card["package"]
    return {
        "ecosystem": package["ecosystem"],
        "version_state": package["version_state_observed"],
        "version_state_conflict": package["version_state_conflict"],
        "os": package["os"],
        "arch": package["arch"],
    }[key]


def test_card_cases():
    fixture = _fixture()
    store = _store()
    for case in fixture["cards"]:
        expected = case["expected"]
        if case["kind"] == "product":
            response = _serve(store, _product_path(fixture[case["subject"]]))
            assert response.http_status == 200
            card = model.build_product_card(response.document)
            for key, value in expected.items():
                assert _product_value(card, key) == value, (case["id"], key)
        elif case["kind"] == "release":
            params = (
                routes.parse_browse_query(
                    case.get("query"), route_name="release-detail"
                )
                if case.get("query")
                else {}
            )
            response = _serve(store, _release_path(fixture[case["subject"]]))
            assert response.http_status == 200
            card = model.build_release_card(response.document, **params)
            for key, value in expected.items():
                assert _release_value(card, key) == value, (case["id"], key)
        elif case["kind"] == "package":
            response = _serve(
                store,
                _PACKAGES_PATH,
                query={"purl": fixture[case["subject"]]},
            )
            assert response.http_status == 200
            card = model.build_package_card(response.document)
            for key, value in expected.items():
                assert _package_value(card, key) == value, (case["id"], key)
        else:
            query = case["query"] or None
            response = _serve(
                store,
                catalog_api.BASE_PATH + "/products",
                query=dict(item.split("=", 1) for item in query.split("&"))
                if query
                else None,
            )
            assert response.http_status == 200
            view = model.build_software_list(response.document)
            assert len(view["cards"]) == expected["cards"], case["id"]
            assert view["state"] == expected["state"], case["id"]


def test_edition_release_package_and_license_stay_distinct():
    fixture = _fixture()
    store = _store()
    product = model.build_product_card(
        _serve(store, _product_path(fixture["product_id"])).document
    )
    edition_ids = {edition["id"] for edition in product["editions"]}
    release_ids = {release["id"] for release in product["releases"]}
    assert edition_ids and release_ids
    assert not edition_ids & release_ids
    versions = {}
    for release in product["releases"]:
        versions.setdefault(release["version_raw"], set()).add(release["edition_id"])
    assert any(len(owners) > 1 for owners in versions.values())

    release = model.build_release_card(
        _serve(store, _release_path(fixture["release_id"])).document
    )
    package_subjects = {package["id"] for package in release["packages"]}
    claim_subjects = {claim["subject_id"] for claim in release["license_claims"]}
    assert package_subjects
    assert claim_subjects
    assert claim_subjects & package_subjects
    for package in release["packages"]:
        assert package["purl"]["type"]
        assert package["ecosystem"] in {"deb", "rpm", "pep440", "semver", "opaque"}
        assert package["os"] and package["arch"]
        assert "edition" not in package


def test_no_installation_counts_or_unit_data():
    fixture = _fixture()
    store = _store()
    cards = [
        model.build_product_card(
            _serve(store, _product_path(fixture["product_id"])).document
        ),
        model.build_release_card(
            _serve(store, _release_path(fixture["release_id"])).document
        ),
        model.build_package_card(
            _serve(
                store,
                _PACKAGES_PATH,
                query={"purl": fixture["package_purl"]},
            ).document
        ),
        model.build_software_list(
            _serve(store, catalog_api.BASE_PATH + "/products").document
        ),
    ]
    for card in cards:
        assert card["counts"] == "catalog_only"
        serialized = json.dumps(card).lower()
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
        catalog_api.assert_no_unit_data(card)


def test_cards_fail_closed_before_rendering():
    fixture = _fixture()
    store = _store()
    document = json.loads(
        json.dumps(_serve(store, _release_path(fixture["release_id"])).document)
    )
    document["serial_number"] = "EXAMPLE-NOT-A-SERIAL"
    try:
        model.build_release_card(document)
    except catalog_api.CatalogLeakError:
        pass
    else:
        raise AssertionError("expected CatalogLeakError for a serial field")

    package = json.loads(
        json.dumps(
            _serve(
                store,
                _PACKAGES_PATH,
                query={"purl": fixture["package_purl"]},
            ).document
        )
    )
    package["hosts_count"] = 3
    card = model.build_package_card(package)
    assert "hosts_count" not in json.dumps(card)
    try:
        model.assert_card_safe({"hosts_count": 3})
    except shell_security.ShellSecurityError as exc:
        assert exc.code == "installation_count_exposed"
    else:
        raise AssertionError("expected ShellSecurityError for an installation count")


def test_dataset_cases():
    fixture = _fixture()
    dataset = catalog_api.load_fixture(API_FIXTURE_PATH)["catalog"]
    for case in fixture["dataset_cases"]:
        patched = catalog_api.CATALOG_MODEL.apply_patch(dataset, case["patch"])
        store = catalog_api.SoftwareCatalogStore(patched)
        expected = case["expected"]
        if "product_cards" in expected:
            page = _serve(store, catalog_api.BASE_PATH + "/products").document
            cards = [
                model.build_product_card(
                    _serve(store, _product_path(item["id"])).document
                )
                for item in page["items"]
            ]
            assert len(cards) == expected["product_cards"], case["id"]
            names = {card["product"]["publisher_name"] for card in cards}
            ids = {card["product"]["publisher_id"] for card in cards}
            assert len(names) == 1
            assert expected["same_publisher_name"] is True
            assert len(ids) == expected["distinct_publisher_ids"]
        elif "license_state" in expected:
            card = model.build_release_card(
                _serve(store, _release_path(fixture["release_id"])).document
            )
            assert card["license_summary"]["state"] == expected["license_state"], case[
                "id"
            ]
            assert len(card["license_claims"]) == expected["license_claims"], case["id"]
            assert card["license_summary"]["unknown"] is expected["license_unknown"], (
                case["id"]
            )
            assert card["license_summary"]["caveat"]
        else:
            card = model.build_release_card(
                _serve(store, _release_path(fixture["release_id"])).document
            )
            mismatches = sum(
                1
                for package in card["packages"]
                if package["platform_ecosystem_mismatch"]
            )
            assert mismatches == expected["mismatch_packages"], case["id"]


def test_a11y_semantics():
    fixture = _fixture()
    contract = model.a11y_contract()
    assert contract["page_heading"] == {
        "level": 1,
        "id": "software-browse-heading",
        "text": "Software catalog",
    }
    assert contract["product_heading_level"] == 2
    assert contract["detail_heading_level"] == 3
    assert contract["skip_link"]["first_focusable"] is True
    assert {region["aria_live"] for region in contract["live_regions"]} == {
        "polite",
        "assertive",
    }
    assert {"4.1.3", "2.4.1"} <= set(contract["wcag_criteria"])
    assert contract["target_size_px"] == 44

    store = _store()
    product = model.build_product_card(
        _serve(store, _product_path(fixture["product_id"])).document
    )
    assert product["a11y"]["heading"]["level"] == 2
    assert product["a11y"]["edition_list"]["role"] == "list"
    assert product["a11y"]["release_list"]["role"] == "list"
    release = model.build_release_card(
        _serve(store, _release_path(fixture["release_id"])).document
    )
    assert release["a11y"]["heading"]["level"] == 3
    assert release["a11y"]["package_list"]["item_count"] == 4


def test_load_fixture_rejects_invalid():
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / "fixture.json"
        path.write_text(json.dumps({"synthetic": False}), encoding="utf-8")
        try:
            model.load_fixture(path)
        except model.SoftwareBrowseModelError:
            pass
        else:
            raise AssertionError(
                "expected SoftwareBrowseModelError for a non-synthetic fixture"
            )


def test_document_matches_contract():
    fixture = _fixture()
    text = DOC_PATH.read_text(encoding="utf-8")
    assert _block(text, "ROUTE TABLE") == routes.render_route_table()
    assert _block(text, "CASE TABLE") == model.render_case_table(fixture)
