"""Tests for the shared-plane hardware catalog browse view (UAD-E15-WP05-T01).

Stdlib-only; runs under the repository's pytest command. Catalog data comes
from the synthetic E13-09 fixture; no device, tenant or serial record is used.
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
from services.api.catalog.hardware import hardware_catalog_api as catalog_api  # noqa: E402
from apps.dashboard.architecture.shell import dashboard_security as shell_security  # noqa: E402
from apps.dashboard.hardware.browse import hardware_browse_model as model  # noqa: E402
from apps.dashboard.hardware.browse import hardware_browse_routes as routes  # noqa: E402

API_FIXTURE_PATH = ROOT / "services/api/catalog/hardware/fixtures.json"
FIXTURE_PATH = HERE / "fixtures.json"
DOC_PATH = ROOT / "docs/architecture/contracts/e15-05-hardware-browse.md"
SECRET = b"synthetic-hardware-browse-cursor-key"
NOW = 1767225600
REQUEST_ID = "dddddddd-dddd-4ddd-8ddd-dddddddddddd"
TENANT_A = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"


def _fixture():
    return model.load_fixture(FIXTURE_PATH)


def _store():
    return catalog_api.HardwareCatalogStore(
        catalog_api.load_fixture(API_FIXTURE_PATH)["catalog"]
    )


def _serve(path, query=None):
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
        query=query,
        now=NOW,
    )


def _product_path(product_id):
    return catalog_api.BASE_PATH + "/products/" + quote(product_id, safe="")


def _revision_path(revision_id):
    return catalog_api.BASE_PATH + "/revisions/" + quote(revision_id, safe="")


def _block(text, name):
    begin, end = f"<!-- BEGIN {name} -->", f"<!-- END {name} -->"
    assert text.count(begin) == 1 and text.count(end) == 1, name
    return text.split(begin, 1)[1].split(end, 1)[0].strip("\n")


def test_api_dependency_fixture_is_available():
    assert API_FIXTURE_PATH.is_file()
    store = _store()
    assert len(store.products()) == 2


def test_route_cases():
    fixture = _fixture()
    for case in fixture["routes"]:
        path = (
            case["path"]
            .replace("{product_handle}", routes.product_handle(fixture["product_id"]))
            .replace(
                "{revision_handle}", routes.revision_handle(fixture["revision_id"])
            )
        )
        expected = case["expected"]
        try:
            match = routes.match_browse_route(path)
        except shell_security.ShellSecurityError as exc:
            assert expected.get("error") == "private_value_in_url", case["id"]
            assert exc.code == "private_value_in_url", case["id"]
        except routes.HardwareBrowseContractError:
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
            parsed = routes.parse_browse_query(case["query"])
            assert routes.build_browse_query(**parsed) == expected["canonical"], case[
                "id"
            ]
        else:
            try:
                routes.parse_browse_query(case["query"])
            except shell_security.ShellSecurityError:
                assert expected["error"] == "private_value_in_url", case["id"]
            except routes.HardwareBrowseContractError:
                assert expected["error"] == "contract", case["id"]
            else:
                raise AssertionError(f"{case['id']}: expected a rejection")


def test_handles_are_opaque_and_stable():
    fixture = _fixture()
    handle = routes.product_handle(fixture["product_id"])
    assert routes.PRODUCT_HANDLE_PATTERN.fullmatch(handle)
    assert handle == routes.product_handle(fixture["product_id"])
    assert handle != routes.product_handle("uad-hw-prod:sample-devices/model-y200")
    assert fixture["product_id"] not in handle
    assert shell_security.private_value_kind(handle) is None
    revision = routes.revision_handle(fixture["revision_id"])
    assert routes.REVISION_HANDLE_PATTERN.fullmatch(revision)
    assert revision != routes.revision_handle(fixture["unresolved_revision_id"])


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
        state = model.browse_state(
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
        "revisions": lambda value: len(value["revisions"]),
        "unresolved": lambda value: value["revision_summary"]["unresolved"],
        "product_present_specs": lambda value: sum(
            1 for spec in value["product"]["specifications"] if spec["present"]
        ),
        "product_unknown_specs": lambda value: len(
            value["product"]["unknown_specifications"]
        ),
        "tab_order_labels": lambda value: [
            item["label"] for item in value["tab_order"]
        ],
        "unresolved_label": lambda value: next(
            revision["label"]
            for revision in value["revisions"]
            if not revision["resolved"]
        ),
        "personal_device": lambda value: value["personal_device"],
        "unit_data": lambda value: value["unit_data"],
    }
    return getters[key](card)


def _revision_value(card, key):
    getters = {
        "status": lambda value: value["status"],
        "label": lambda value: value["label"],
        "resolved": lambda value: value["resolved"],
        "present_specs": lambda value: sum(
            1 for spec in value["specifications"] if spec["present"]
        ),
        "unknown_specs": lambda value: len(value["unknown_specifications"]),
    }
    return getters[key](card)


def test_card_cases():
    fixture = _fixture()
    for case in fixture["cards"]:
        expected = case["expected"]
        if case["kind"] == "product":
            response = _serve(_product_path(fixture[case["subject"]]))
            assert response.http_status == 200
            card = model.build_product_card(response.document)
            for key, value in expected.items():
                assert _product_value(card, key) == value, (case["id"], key)
        elif case["kind"] == "revision":
            response = _serve(_revision_path(fixture[case["subject"]]))
            assert response.http_status == 200
            card = model.build_revision_card(response.document)
            for key, value in expected.items():
                assert _revision_value(card, key) == value, (case["id"], key)
        else:
            category = None
            query = case["query"] or None
            if query:
                parsed = routes.parse_browse_query(query)
                category = parsed.get("category")
            response = _serve(catalog_api.BASE_PATH + "/products", query=query)
            assert response.http_status == 200
            view = model.build_product_list(response.document, category=category)
            assert len(view["cards"]) == expected["cards"], case["id"]
            assert view["state"] == expected["state"], case["id"]


def test_product_and_revision_facts_are_separate():
    fixture = _fixture()
    detail = _serve(_product_path(fixture["product_id"])).document
    card = model.build_product_card(detail)
    product_present = {
        spec["name"] for spec in card["product"]["specifications"] if spec["present"]
    }
    revision_present = {
        spec["name"]
        for revision in card["revisions"]
        for spec in revision["specifications"]
        if spec["present"]
    }
    assert product_present
    assert revision_present
    assert not product_present & revision_present
    for spec in card["product"]["specifications"]:
        if spec["present"]:
            assert spec["name"] in product_present
    for revision in card["revisions"]:
        for spec in revision["specifications"]:
            if spec["present"]:
                assert spec["name"] in revision_present


def test_unresolved_revision_is_explicit():
    fixture = _fixture()
    detail = _serve(_product_path(fixture["product_id"])).document
    card = model.build_product_card(detail)
    unresolved = [
        revision for revision in card["revisions"] if not revision["resolved"]
    ]
    assert len(unresolved) == 1
    revision = unresolved[0]
    assert revision["label"] is None
    assert revision["status"] == "unresolved"
    assert revision["title"] == "Revision unresolved"
    assert revision["caveat"]
    for evidenced in (item for item in card["revisions"] if item["resolved"]):
        assert isinstance(evidenced["label"], str) and evidenced["label"]


def test_cards_show_evidence_and_unknown_specs():
    fixture = _fixture()
    detail = _serve(_product_path(fixture["product_id"])).document
    card = model.build_product_card(detail)
    assert card["product"]["evidence"]
    for spec in card["product"]["specifications"]:
        if spec["present"]:
            assert spec["evidence"]
        else:
            assert spec["value"] is None
            assert spec["value_status"] == "unknown"
            assert spec["evidence"] == []
            assert spec["name"] in card["product"]["unknown_specifications"]
    for revision in card["revisions"]:
        assert revision["evidence"]
        for spec in revision["specifications"]:
            if spec["present"]:
                assert spec["evidence"]
            else:
                assert spec["evidence"] == []


def test_no_unit_or_personal_device_data():
    fixture = _fixture()
    rendered = [
        model.build_product_card(_serve(_product_path(fixture["product_id"])).document),
        model.build_revision_card(
            _serve(_revision_path(fixture["revision_id"])).document
        ),
        model.build_product_list(_serve(catalog_api.BASE_PATH + "/products").document),
    ]
    for view in rendered:
        serialized = json.dumps(view).lower()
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


def test_catalog_leak_is_rejected_before_rendering():
    fixture = _fixture()
    detail = json.loads(
        json.dumps(_serve(_product_path(fixture["product_id"])).document)
    )
    detail["serial_number"] = "EXAMPLE-NOT-A-SERIAL"
    try:
        model.build_product_card(detail)
    except catalog_api.CatalogLeakError:
        pass
    else:
        raise AssertionError("expected CatalogLeakError for a serial field")
    nested = json.loads(
        json.dumps(_serve(_product_path(fixture["product_id"])).document)
    )
    nested["specifications"][0]["evidence"][0]["device_id"] = "EXAMPLE-DEVICE"
    try:
        model.build_product_card(nested)
    except catalog_api.CatalogLeakError:
        pass
    else:
        raise AssertionError("expected CatalogLeakError for a nested device field")


def test_a11y_semantics():
    fixture = _fixture()
    contract = model.a11y_contract()
    assert contract["page_heading"] == {
        "level": 1,
        "id": "hardware-browse-heading",
        "text": "Hardware catalog",
    }
    assert contract["product_heading_level"] == 2
    assert contract["revision_heading_level"] == 3
    assert contract["skip_link"]["first_focusable"] is True
    assert {region["aria_live"] for region in contract["live_regions"]} == {
        "polite",
        "assertive",
    }
    assert {"4.1.3", "2.4.1"} <= set(contract["wcag_criteria"])
    assert contract["target_size_px"] == 44

    detail = _serve(_product_path(fixture["product_id"])).document
    card = model.build_product_card(detail)
    assert card["a11y"]["heading"]["level"] == 2
    assert card["a11y"]["revision_list"]["role"] == "list"
    tab_order = [item["handle"] for item in card["tab_order"]]
    assert tab_order == [revision["handle"] for revision in card["revisions"]]
    assert len(tab_order) == 3
    assert any(not revision["resolved"] for revision in card["revisions"])


def test_load_fixture_rejects_invalid():
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / "fixture.json"
        path.write_text(json.dumps({"synthetic": False}), encoding="utf-8")
        try:
            model.load_fixture(path)
        except model.HardwareBrowseModelError:
            pass
        else:
            raise AssertionError(
                "expected HardwareBrowseModelError for a non-synthetic fixture"
            )


def test_document_matches_contract():
    fixture = _fixture()
    text = DOC_PATH.read_text(encoding="utf-8")
    assert _block(text, "ROUTE TABLE") == routes.render_route_table()
    assert _block(text, "CASE TABLE") == model.render_case_table(fixture)
