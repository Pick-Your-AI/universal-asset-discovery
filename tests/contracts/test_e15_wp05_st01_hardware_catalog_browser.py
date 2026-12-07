"""Offline contract tests for UAD-E15-WP05-T01-ST01 (#1117).

Exercises every synthetic fixture case and negative control at
``tests/fixtures/uad/e15/hardware/browse/`` against the parent T01 modules
(``apps/dashboard/hardware/browse/hardware_browse_model.py`` and
``hardware_browse_routes.py``), covering synthetic two revisions, partial
catalog attribution, keyboard navigation / WCAG 2.2 AA semantics, URL-safe
opaque handle routing, shared-plane tenant isolation, and fail-closed unit/leak
guards. Python 3.12+ stdlib only, 100% offline, synthetic data only.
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
from apps.dashboard.hardware.browse import hardware_browse_model as model  # noqa: E402
from apps.dashboard.hardware.browse import hardware_browse_routes as routes  # noqa: E402
from services.api.architecture.contracts import boundaries, request_context  # noqa: E402
from services.api.catalog.hardware import hardware_catalog_api as catalog_api  # noqa: E402

FIXTURE_DIR = ROOT / "tests" / "fixtures" / "uad" / "e15" / "hardware" / "browse"
BROWSE_FIXTURE_PATH = FIXTURE_DIR / "fixtures.json"
CASES_PATH = FIXTURE_DIR / "cases.json"
CONTROLS_PATH = FIXTURE_DIR / "negative-controls.json"
README_PATH = FIXTURE_DIR / "README.md"
CONTRACT_DOC_PATH = ROOT / "docs" / "architecture" / "contracts" / "e15-05-hardware-browse.md"

SECRET = b"synthetic-e15-hardware-browse-cursor-key"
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


def _store(catalog: dict | None = None) -> catalog_api.HardwareCatalogStore:
    if catalog is None:
        catalog = CASES_DATA["catalog"]
    return catalog_api.HardwareCatalogStore(catalog)


def _api_fixture_store() -> catalog_api.HardwareCatalogStore:
    api_path = ROOT / BROWSE_FIXTURE["api_fixture"]
    return catalog_api.HardwareCatalogStore(catalog_api.load_fixture(api_path)["catalog"])


def _serve(
    store: catalog_api.HardwareCatalogStore,
    path: str,
    query: str | None = None,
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


def _revision_api_path(revision_id: str) -> str:
    return catalog_api.BASE_PATH + "/revisions/" + quote(revision_id, safe="")


def _control_by_id(control_id: str) -> dict:
    return next(ctrl for ctrl in CONTROLS if ctrl["control_id"] == control_id)


def _set_nested(document: dict, path: list[str | int], value: object) -> dict:
    target = copy.deepcopy(document)
    cursor: object = target
    for step in path[:-1]:
        cursor = cursor[step]  # type: ignore[index]
    cursor[path[-1]] = value  # type: ignore[index]
    return target


def _assert_no_unit_or_tenant_leak(payload: object, label: str) -> None:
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
        assert data["issue"] == 1117
        assert data["work_item"] == "UAD-E15-WP05-T01-ST01"
        assert data["parent_work_item"] == "UAD-E15-WP05-T01"
        assert data["synthetic"] is True
        assert data["synthetic_only"] is True
        assert data["contains_real_pii_or_serials"] is False

    for group_name in ("route_cases", "query_cases", "card_cases", "state_cases"):
        group = CASES_DATA[group_name]
        assert group, group_name
        assert all(case.get("synthetic") is True and case["id"] for case in group)
        assert len({case["id"] for case in group}) == len(group), group_name

    assert all(ctrl.get("synthetic") is True and ctrl["control_id"] for ctrl in CONTROLS)
    assert len({ctrl["control_id"] for ctrl in CONTROLS}) == len(CONTROLS)

    required_card_categories = {
        "synthetic_two_revisions",
        "partial_catalog_attribution",
        "list_view",
    }
    assert required_card_categories <= {case["category"] for case in CASES_DATA["card_cases"]}

    store = _store()
    assert len(store.products()) == 3
    assert len(store.revisions()) == 6


def test_browse_fixture_runs_against_parent_harness() -> None:
    store = _api_fixture_store()
    for case in BROWSE_FIXTURE["routes"]:
        path = (
            case["path"]
            .replace("{product_handle}", routes.product_handle(BROWSE_FIXTURE["product_id"]))
            .replace("{revision_handle}", routes.revision_handle(BROWSE_FIXTURE["revision_id"]))
        )
        expected = case["expected"]
        try:
            match = routes.match_browse_route(path)
        except shell_security.ShellSecurityError as exc:
            assert expected.get("error") == exc.code, case["id"]
        except routes.HardwareBrowseContractError:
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
            parsed = routes.parse_browse_query(case["query"])
            assert routes.build_browse_query(**parsed) == expected["canonical"], case["id"]
        else:
            with pytest.raises((shell_security.ShellSecurityError, routes.HardwareBrowseContractError)):
                routes.parse_browse_query(case["query"])

    for case in BROWSE_FIXTURE["states"]:
        state = model.browse_state(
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
            assert len(card["revisions"]) == expected["revisions"]
            assert card["revision_summary"]["unresolved"] == expected["unresolved"]
            assert [item["label"] for item in card["tab_order"]] == expected["tab_order_labels"]
        elif case["kind"] == "revision":
            resp = _serve(store, _revision_api_path(BROWSE_FIXTURE[case["subject"]]))
            assert resp.http_status == 200
            card = model.build_revision_card(resp.document)
            assert card["status"] == expected["status"]
            assert card["label"] == expected["label"]
            assert card["resolved"] is expected["resolved"]
        else:
            parsed = routes.parse_browse_query(case["query"])
            resp = _serve(store, catalog_api.BASE_PATH + "/products", query=case["query"] or None)
            assert resp.http_status == 200
            view = model.build_product_list(resp.document, category=parsed.get("category"))
            assert len(view["cards"]) == expected["cards"]
            assert view["state"] == expected["state"]


@pytest.mark.parametrize("case", CASES_DATA["route_cases"], ids=[c["id"] for c in CASES_DATA["route_cases"]])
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
        if "{revision_handle}" in path:
            handle = routes.revision_handle(subject_id)
            path = path.replace("{revision_handle}", handle)
            assert routes.REVISION_HANDLE_PATTERN.fullmatch(handle)
            assert handle == routes.revision_handle(subject_id)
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


@pytest.mark.parametrize("case", CASES_DATA["query_cases"], ids=[c["id"] for c in CASES_DATA["query_cases"]])
def test_query_cases(case: dict) -> None:
    expected = case["expected"]
    parsed = routes.parse_browse_query(case["query"])
    assert parsed == expected["parsed"], case["id"]
    assert routes.build_browse_query(**parsed) == expected["canonical"], case["id"]


@pytest.mark.parametrize("case", CASES_DATA["state_cases"], ids=[c["id"] for c in CASES_DATA["state_cases"]])
def test_boundary_state_cases(case: dict) -> None:
    expected = case["expected"]
    state = model.browse_state(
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
    _assert_no_unit_or_tenant_leak(state, case["id"])


@pytest.mark.parametrize("case", CASES_DATA["card_cases"], ids=[c["id"] for c in CASES_DATA["card_cases"]])
def test_card_cases_revisions_attribution_and_list(case: dict) -> None:
    store = _store()
    expected = case["expected"]

    if case["kind"] == "product":
        resp = _serve(store, _product_api_path(case["subject_id"]))
        assert resp.http_status == 200, case["id"]
        card = model.build_product_card(resp.document)
        _assert_no_unit_or_tenant_leak(card, case["id"])

        assert card["card_kind"] == expected["card_kind"]
        assert card["collection"] == expected["collection"]
        assert card["unit_data"] == expected["unit_data"]
        assert card["personal_device"] is expected["personal_device"]
        assert card["product"]["title"] == expected["title"]
        assert card["product"]["vendor_name"] == expected["vendor_name"]
        assert card["product"]["category"] == expected["category"]
        assert card["product"]["aliases"] == expected["aliases"]
        assert card["product"]["evidence"]
        assert card["revision_summary"] == expected["revision_summary"]
        assert [item["label"] for item in card["tab_order"]] == expected["tab_order_labels"]
        assert [item["handle"] for item in card["tab_order"]] == [
            rev["handle"] for rev in card["revisions"]
        ]

        specs = card["product"]["specifications"]
        present_specs = [spec for spec in specs if spec["present"]]
        absent_specs = [spec for spec in specs if not spec["present"]]
        assert len(present_specs) == expected["product_present_specs"], case["id"]
        assert len(card["product"]["unknown_specifications"]) == expected["product_unknown_specs"], case["id"]
        assert sorted(card["product"]["unknown_specifications"]) == sorted(expected["projected_unknown_specs"])

        by_name = {spec["name"]: spec for spec in specs}
        for name in expected["recorded_unknown_specs"]:
            spec = by_name[name]
            assert spec["present"] is True
            assert spec["value"] is None
            assert spec["value_status"] == "unknown"
            assert spec["display"] == "unknown"
            assert spec["evidence"]
        for name in expected["projected_unknown_specs"]:
            spec = by_name[name]
            assert spec["present"] is False
            assert spec["value"] is None
            assert spec["value_status"] == "unknown"
            assert spec["display"] == "unknown"
            assert spec["evidence"] == []
        for name, spec_exp in expected.get("published_product_specs", {}).items():
            spec = by_name[name]
            assert spec["present"] is True
            assert spec["value_status"] == "published"
            assert spec["value"] == spec_exp["value"]
            assert spec["display"] == spec_exp["display"]
            assert spec["evidence"]

        if "evidence_rights_expected" in expected:
            assert any(
                edge["rights"] == expected["evidence_rights_expected"]
                and edge["terms"] == expected["evidence_terms_expected"]
                for edge in card["product"]["evidence"]
            )

        # Product and revision specs never overlap across subjects
        product_present_names = {spec["name"] for spec in present_specs}
        revision_present_names = {
            spec["name"]
            for rev in card["revisions"]
            for spec in rev["specifications"]
            if spec["present"]
        }
        assert not (product_present_names & revision_present_names), case["id"]

        for rev_exp in expected.get("revisions_expected", []):
            actual_rev = next(
                rev for rev in card["revisions"] if rev["revision_id"] == rev_exp["id"]
            )
            assert actual_rev["label"] == rev_exp["label"]
            assert actual_rev["status"] == rev_exp["status"]
            assert actual_rev["resolved"] is rev_exp["resolved"]
            assert actual_rev["title"] == rev_exp["title"]
            assert actual_rev["heading"]["level"] == 3
            assert actual_rev["evidence"]
            assert (actual_rev["caveat"] is not None) is rev_exp["caveat_present"]
            rev_present = [s for s in actual_rev["specifications"] if s["present"]]
            assert len(rev_present) == rev_exp["present_specs"]
            assert len(actual_rev["unknown_specifications"]) == rev_exp["unknown_specs"]
            rev_by_name = {s["name"]: s for s in actual_rev["specifications"]}
            for name, val in rev_exp.get("published_specs", {}).items():
                assert rev_by_name[name]["value_status"] == "published"
                assert rev_by_name[name]["value"] == val
                assert rev_by_name[name]["evidence"]
            for name, val in rev_exp.get("measured_specs", {}).items():
                assert rev_by_name[name]["value_status"] == "measured"
                assert rev_by_name[name]["value"] == val
                assert any(e["kind"] == "measurement" for e in rev_by_name[name]["evidence"])
        return

    if case["kind"] == "revision":
        resp = _serve(store, _revision_api_path(case["subject_id"]))
        assert resp.http_status == 200, case["id"]
        card = model.build_revision_card(resp.document)
        _assert_no_unit_or_tenant_leak(card, case["id"])

        assert card["card_kind"] == expected["card_kind"]
        assert card["status"] == expected["status"]
        assert card["label"] == expected["label"]
        assert card["resolved"] is expected["resolved"]
        assert card["title"] == expected["title"]
        assert (card["caveat"] is not None) is expected["caveat_present"]
        assert len([s for s in card["specifications"] if s["present"]]) == expected["present_specs"]
        assert len(card["unknown_specifications"]) == expected["unknown_specs"]
        by_name = {s["name"]: s for s in card["specifications"]}
        for name, val in expected.get("measured_specs", {}).items():
            assert by_name[name]["value_status"] == "measured"
            assert by_name[name]["value"] == val
        return

    query = case["query"] or None
    category = None
    if query and "limit=" not in query:
        category = routes.parse_browse_query(query).get("category")
    resp = _serve(store, catalog_api.BASE_PATH + "/products", query=query)
    assert resp.http_status == 200, case["id"]
    view = model.build_product_list(resp.document, category=category)
    _assert_no_unit_or_tenant_leak(view, case["id"])

    assert view["state"] == expected["state"], case["id"]
    assert view["collection"] == expected["collection"], case["id"]
    assert view["unit_data"] == expected["unit_data"], case["id"]
    assert len(view["cards"]) == expected["cards"], case["id"]
    assert bool(view["pagination"]["next_cursor"]) is expected["next_cursor"], case["id"]
    assert view["pagination"]["in_url"] is expected["pagination_in_url"], case["id"]
    assert view["a11y"]["tab_order"] == [c["handle"] for c in view["cards"]], case["id"]
    if "product_ids" in expected:
        expected_handles = [routes.product_handle(pid) for pid in expected["product_ids"]]
        assert [c["handle"] for c in view["cards"]] == expected_handles


def test_keyboard_navigation_and_wcag_a11y_contract() -> None:
    expected = CASES_DATA["keyboard_and_a11y"]
    contract = model.a11y_contract()

    assert contract["page_heading"] == expected["page_heading"]
    assert contract["product_heading_level"] == expected["product_heading_level"]
    assert contract["revision_heading_level"] == expected["revision_heading_level"]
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

    # Validate against E15-01 shell validator
    shell_compatible = {
        **contract,
        "status_politeness": dict(shell_a11y.STATUS_POLITENESS),
        "focus_targets": dict(shell_a11y.FOCUS_TARGETS),
    }
    assert shell_a11y.validate_a11y_contract(shell_compatible) == ()

    # Product detail revision tab order preserves document order including unresolved revision
    store = _store()
    detail = _serve(
        store, _product_api_path("uad-hw-prod:synthetic-silicon/nova-x100")
    ).document
    card = model.build_product_card(detail)
    assert card["a11y"]["region"] == {"role": "region", "aria_labelledby": "product-heading"}
    assert card["a11y"]["heading"] == {
        "level": 2,
        "id": "product-heading",
        "text": "Nova X100",
    }
    assert card["a11y"]["revision_list"] == {
        "role": "list",
        "item_role": "listitem",
        "item_count": 3,
    }
    assert [item["position"] for item in card["tab_order"]] == [0, 1, 2]
    assert [item["handle"] for item in card["tab_order"]] == [
        rev["handle"] for rev in card["revisions"]
    ]
    assert [item["path"] for item in card["tab_order"]] == [
        rev["path"] for rev in card["revisions"]
    ]


def test_negative_control_route_private_values_and_contract() -> None:
    ctrl = _control_by_id("NC-BROWSE-001-ROUTE-PRIVATE-VALUES-AND-CONTRACT")
    for entry in ctrl["route_cases"]:
        if entry["expected_error"] == "private_value_in_url":
            with pytest.raises(shell_security.ShellSecurityError) as exc_info:
                routes.match_browse_route(entry["path"])
            assert exc_info.value.code == "private_value_in_url", entry["case_id"]
        else:
            with pytest.raises(routes.HardwareBrowseContractError):
                routes.match_browse_route(entry["path"])

    for bad_input in ctrl["empty_handle_inputs"]:
        with pytest.raises(routes.HardwareBrowseContractError):
            routes.product_handle(bad_input)  # type: ignore[arg-type]
        with pytest.raises(routes.HardwareBrowseContractError):
            routes.revision_handle(bad_input)  # type: ignore[arg-type]


def test_negative_control_shared_plane_and_query_rejections() -> None:
    ctrl = _control_by_id("NC-BROWSE-002-SHARED-PLANE-AND-QUERY-REJECTIONS")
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
    with pytest.raises(routes.HardwareBrowseContractError):
        routes.assert_shared_plane(bad_plane_route, None)

    for entry in ctrl["query_cases"]:
        if entry["expected_error"] == "private_value_in_url":
            with pytest.raises(shell_security.ShellSecurityError) as exc_info:
                routes.parse_browse_query(entry["query"])
            assert exc_info.value.code == "private_value_in_url", entry["case_id"]
        else:
            with pytest.raises(routes.HardwareBrowseContractError):
                routes.parse_browse_query(entry["query"])

    with pytest.raises(routes.HardwareBrowseContractError):
        routes.parse_browse_query(123)  # type: ignore[arg-type]

    for bad_category in ctrl["invalid_build_categories"]:
        with pytest.raises(routes.HardwareBrowseContractError):
            routes.build_browse_query(bad_category)


def test_negative_control_unit_data_and_private_key_leaks() -> None:
    ctrl = _control_by_id("NC-BROWSE-003-UNIT-DATA-AND-PRIVATE-KEY-LEAKS")
    store = _store()
    product_detail = _serve(
        store, _product_api_path("uad-hw-prod:synthetic-silicon/nova-x100")
    ).document
    revision_detail = _serve(
        store, _revision_api_path("uad-hw-rev:synthetic-silicon/nova-x100/a0")
    ).document
    product_list = _serve(store, catalog_api.BASE_PATH + "/products").document

    targets = {
        "product_detail": (product_detail, model.build_product_card),
        "revision_detail": (revision_detail, model.build_revision_card),
        "product_list": (product_list, model.build_product_list),
    }

    for entry in ctrl["catalog_leak_mutations"]:
        base_doc, builder = targets[entry["target"]]
        mutated = _set_nested(base_doc, entry["path"], entry["value"])
        with pytest.raises(catalog_api.CatalogLeakError):
            builder(mutated)

    for entry in ctrl["card_security_mutations"]:
        if entry["target"] == "direct_assert_card_safe":
            with pytest.raises(shell_security.ShellSecurityError) as exc_info:
                model._assert_card_safe(entry["payload"])
            assert exc_info.value.code == entry["expected_code"], entry["case_id"]
        else:
            base_doc, builder = targets[entry["target"]]
            mutated = _set_nested(base_doc, entry["path"], entry["value"])
            with pytest.raises(shell_security.ShellSecurityError) as exc_info:
                builder(mutated)
            assert exc_info.value.code == entry["expected_code"], entry["case_id"]


def test_negative_control_model_and_attribution_integrity() -> None:
    ctrl = _control_by_id("NC-BROWSE-004-MODEL-AND-ATTRIBUTION-INTEGRITY")
    store = _store()
    product_detail = _serve(
        store, _product_api_path("uad-hw-prod:synthetic-silicon/nova-x100")
    ).document
    revision_detail = _serve(
        store, _revision_api_path("uad-hw-rev:synthetic-silicon/nova-x100/a0")
    ).document

    targets = {
        "product_detail": (product_detail, model.build_product_card),
        "revision_detail": (revision_detail, model.build_revision_card),
    }

    for entry in ctrl["model_rejections"]:
        base_doc, builder = targets[entry["target"]]
        mutated = _set_nested(base_doc, entry["path"], entry["value"])
        with pytest.raises(model.HardwareBrowseModelError) as exc_info:
            builder(mutated)
        assert entry["expected_substring"] in str(exc_info.value).lower(), entry["case_id"]

    with pytest.raises(model.HardwareBrowseModelError):
        model.build_product_card([])  # type: ignore[arg-type]
    with pytest.raises(model.HardwareBrowseModelError):
        model.build_product_card({"product": {}})
    with pytest.raises(model.HardwareBrowseModelError):
        model.build_revision_card({})
    with pytest.raises(model.HardwareBrowseModelError):
        model.build_product_list({})
    with pytest.raises(model.HardwareBrowseModelError):
        model.browse_state(http_status=True)  # type: ignore[arg-type]
    with pytest.raises(model.HardwareBrowseModelError):
        model._state("nonexistent", "safe message")
    with pytest.raises(shell_security.ShellSecurityError) as exc_info:
        model._state("error", "leak synthetic@example.invalid")
    assert exc_info.value.code == "private_value_in_message"

    leak_check = ctrl["raw_server_error_leak_check"]
    state = model.browse_state(
        http_status=leak_check["http_status"],
        document=leak_check["document"],
    )
    serialized = json.dumps(state).lower()
    for token in leak_check["forbidden_tokens"]:
        assert token not in serialized


def test_negative_control_fixture_loader_guards() -> None:
    ctrl = _control_by_id("NC-BROWSE-005-FIXTURE-LOADER-GUARDS")
    with tempfile.TemporaryDirectory() as directory:
        tmp = Path(directory)
        for entry in ctrl["mutations"]:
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
            with pytest.raises(model.HardwareBrowseModelError):
                model.load_fixture(bad_path)

        invalid_json = tmp / "invalid.json"
        invalid_json.write_text("{not-json", encoding="utf-8")
        with pytest.raises(model.HardwareBrowseModelError):
            model.load_fixture(invalid_json)

        with pytest.raises(model.HardwareBrowseModelError):
            model.load_fixture(tmp / "does-not-exist.json")
