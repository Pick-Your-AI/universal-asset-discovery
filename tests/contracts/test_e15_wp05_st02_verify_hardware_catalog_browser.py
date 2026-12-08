"""Offline stdlib-only contract verification suite for UAD-E15-WP05-T01-ST02 (#1118).

Executes all contract verification checks against the sibling ST01 synthetic
fixtures (``tests/fixtures/uad/e15/hardware/browse/``, #1117) and the parent
T01 hardware catalog browser implementation
(``apps/dashboard/hardware/browse/``, #1090).

Package-specific invariant verified:
    Cards show catalog evidence and unknown specs without serial or personal devices.

Python 3.12+ standard library only (plus pytest runner), 100% offline, zero
live network or database connections, synthetic data only. Records command,
exit expectation, assertions, explicit capability dispositions, and explicit
unexercised capabilities without mutating existing parent code, receipts, or docs.
"""

from __future__ import annotations

import ast
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import socket
import sys
import tempfile
from typing import Any
import unittest.mock
from urllib.parse import quote
import urllib.request

import pytest

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from apps.dashboard.architecture.shell import dashboard_a11y as shell_a11y  # noqa: E402
from apps.dashboard.architecture.shell import dashboard_security as shell_security  # noqa: E402
from services.api.architecture.contracts import boundaries, request_context  # noqa: E402
from services.api.catalog.hardware import hardware_catalog_api as catalog_api  # noqa: E402

WORK_ITEM_ID = "UAD-E15-WP05-T01-ST02"
ISSUE_NUMBER = 1118
PARENT_WORK_ITEM_ID = "UAD-E15-WP05-T01"
PARENT_ISSUE_NUMBER = 1090
SIBLING_WORK_ITEM_ID = "UAD-E15-WP05-T01-ST01"
SIBLING_ISSUE_NUMBER = 1117

PACKAGE_INVARIANT = (
    "Cards show catalog evidence and unknown specs without serial or personal devices."
)

COMMAND_STRING = (
    "PYTHONPATH=packages /tmp/uad-pytest-venv/bin/pytest -p no:cacheprovider -q "
    "tests/contracts/test_e15_wp05_st02_verify_hardware_catalog_browser.py"
)

BROWSE_DIR = ROOT / "apps" / "dashboard" / "hardware" / "browse"
ROUTES_PATH = BROWSE_DIR / "hardware_browse_routes.py"
MODEL_PATH = BROWSE_DIR / "hardware_browse_model.py"
PARENT_FIXTURE_PATH = BROWSE_DIR / "fixtures.json"
PARENT_TEST_PATH = BROWSE_DIR / "test_dashboard_hardware_browse.py"

FIXTURE_DIR = ROOT / "tests" / "fixtures" / "uad" / "e15" / "hardware" / "browse"
ST01_FIXTURE_PATH = FIXTURE_DIR / "fixtures.json"
CASES_PATH = FIXTURE_DIR / "cases.json"
CONTROLS_PATH = FIXTURE_DIR / "negative-controls.json"
FIXTURE_README_PATH = FIXTURE_DIR / "README.md"
SIBLING_ST01_TEST_PATH = (
    ROOT / "tests" / "contracts" / "test_e15_wp05_st01_hardware_catalog_browser.py"
)

API_FIXTURE_PATH = ROOT / "services" / "api" / "catalog" / "hardware" / "fixtures.json"
CONTRACT_DOC_PATH = ROOT / "docs" / "architecture" / "contracts" / "e15-05-hardware-browse.md"
THREE_COLLECTIONS_DOC_PATH = ROOT / "docs" / "architecture" / "three-collections.md"
ADR_0002_PATH = ROOT / "docs" / "adrs" / "0002-passive-source-contract.md"

T01_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E15-WP05-T01.md"
ST01_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E15-WP05-T01-ST01.md"
ST02_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E15-WP05-T01-ST02.md"

SECRET = b"synthetic-e15-wp05-st02-browse-cursor-key"

FORBIDDEN_RUNTIME_IMPORTS: frozenset[str] = frozenset(
    {
        "aiohttp",
        "asyncpg",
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
    "15941709-aeca-49bd-bad5-7bda6f21a620",
    "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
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
        "capability_id": "UNEXERCISED-LIVE-BROWSER-DOM-CSS-CONTRAST",
        "capability": "Live browser DOM rendering, CSS layout, focus-visible styling, and measured color contrast",
        "disposition": "not_run",
        "owner_or_boundary": "Browser UI component and visual accessibility harness",
        "reason": (
            "Section 10 defers live browser, DOM, and CSS rendering; contrast and computed "
            "layout checks are verified later against real rendered frontend components."
        ),
        "evidence_ref": "docs/architecture/contracts/e15-05-hardware-browse.md",
        "contract_keyword": "No browser, DOM or CSS rendering",
    },
    {
        "capability_id": "UNEXERCISED-LIVE-API-HTTP-TRANSPORT",
        "capability": "Live HTTP network transport against a running E13-09 hardware catalog service",
        "disposition": "not_run",
        "owner_or_boundary": "Runtime HTTP gateway and E13-09 service deployment",
        "reason": (
            "Section 10 states there are no live API calls in the offline contract suite; "
            "cards are built from recorded synthetic E13-09 JSON documents."
        ),
        "evidence_ref": "docs/architecture/contracts/e15-05-hardware-browse.md",
        "contract_keyword": "No live API calls",
    },
    {
        "capability_id": "UNEXERCISED-SHELL-PAGINATION-CURSOR-NAVIGATION",
        "capability": "Interactive shell-state pagination advancing across next_cursor pages",
        "disposition": "not_run",
        "owner_or_boundary": "E15-01 dashboard shell state manager",
        "reason": (
            "Section 10 defers following next_cursor to shell state interactions while "
            "keeping the signed cursor intentionally absent from the browser URL."
        ),
        "evidence_ref": "docs/architecture/contracts/e15-05-hardware-browse.md",
        "contract_keyword": "Pagination interaction (following",
    },
    {
        "capability_id": "UNEXERCISED-PLATFORM-MATRIX-VERIFICATION",
        "capability": "Cross-platform execution matrix verification in project/platform-matrix.yaml",
        "disposition": "unknown",
        "owner_or_boundary": "Release platform verification matrix",
        "reason": (
            "Section 10 explicitly keeps project/platform-matrix.yaml marked not-yet-verified "
            "for this standalone offline hardware catalog browser contract."
        ),
        "evidence_ref": "docs/architecture/contracts/e15-05-hardware-browse.md",
        "contract_keyword": "not-yet-verified",
    },
    {
        "capability_id": "UNEXERCISED-COMPUTE-PARTICIPATION-AND-UNIT-WRITES",
        "capability": "Compute participation, device telemetry writes, and MDM/unit mutations",
        "disposition": "not_supported",
        "owner_or_boundary": "ADR 0002 separate authorized compute opt-in and user_data plane",
        "reason": (
            "Section 1 and ADR 0002 restrict the hardware catalog browser to read-only "
            "shared_catalog browsing; compute participation and unit-specific actions are "
            "unsupported here and require separate explicit operational approval."
        ),
        "evidence_ref": "docs/architecture/contracts/e15-05-hardware-browse.md",
        "contract_keyword": "read-only and shared-plane",
    },
)


def _load_module(module_name: str, file_path: Path) -> Any:
    """Load a module via spec_from_file_location with sys.modules registered first."""
    existing = sys.modules.get(module_name)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(module_name, file_path)
    assert spec is not None and spec.loader is not None, f"cannot load {file_path}"
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


routes = _load_module("uad_e15_wp05_st02_routes", ROUTES_PATH)
model = _load_module("uad_e15_wp05_st02_model", MODEL_PATH)

PARENT_FIXTURE: dict[str, Any] = model.load_fixture(PARENT_FIXTURE_PATH)
ST01_FIXTURE: dict[str, Any] = model.load_fixture(ST01_FIXTURE_PATH)
CASES_DATA: dict[str, Any] = json.loads(CASES_PATH.read_text(encoding="utf-8"))
CONTROLS_DATA: dict[str, Any] = json.loads(CONTROLS_PATH.read_text(encoding="utf-8"))
CONTRACT_DOC: str = CONTRACT_DOC_PATH.read_text(encoding="utf-8")
THREE_COLLECTIONS_DOC: str = THREE_COLLECTIONS_DOC_PATH.read_text(encoding="utf-8")
ADR_0002_DOC: str = ADR_0002_PATH.read_text(encoding="utf-8")

NOW: int = CASES_DATA["now"]
REQUEST_ID: str = CASES_DATA["request_id"]
CONTROLS: list[dict[str, Any]] = CONTROLS_DATA["controls"]


@pytest.fixture(autouse=True)
def _forbid_live_network(monkeypatch: pytest.MonkeyPatch) -> None:
    """Ensure zero live socket or HTTP calls can happen during any test."""

    def _deny(*_args: Any, **_kwargs: Any) -> Any:
        raise AssertionError("offline verification suite must never open live sockets/HTTP")

    monkeypatch.setattr(socket, "socket", _deny)
    monkeypatch.setattr(socket, "create_connection", _deny)
    monkeypatch.setattr(urllib.request, "urlopen", _deny)


# --- helpers ------------------------------------------------------------------


def _store(catalog: dict[str, Any] | None = None) -> catalog_api.HardwareCatalogStore:
    if catalog is None:
        catalog = CASES_DATA["catalog"]
    return catalog_api.HardwareCatalogStore(catalog)


def _api_fixture_store() -> catalog_api.HardwareCatalogStore:
    api_path = ROOT / ST01_FIXTURE["api_fixture"]
    return catalog_api.HardwareCatalogStore(catalog_api.load_fixture(api_path)["catalog"])


def _serve(
    store: catalog_api.HardwareCatalogStore,
    path: str,
    *,
    query: str | None = None,
    method: str = "GET",
    plane: request_context.Plane = request_context.Plane.SHARED_CATALOG,
    tenant_id: str | None = None,
    scopes: set[str] | None = None,
) -> catalog_api.CatalogResponse:
    return catalog_api.serve(
        store,
        method=method,
        path=path,
        context=request_context.RequestContext(
            request_id=REQUEST_ID,
            plane=plane,
            tenant_id=tenant_id,
        ),
        principal_kind=boundaries.PrincipalKind.INTERACTIVE_USER,
        scopes={"catalog:read"} if scopes is None else scopes,
        secret=SECRET,
        query=query,
        now=NOW,
    )


def _product_api_path(product_id: str) -> str:
    return catalog_api.BASE_PATH + "/products/" + quote(product_id, safe="")


def _revision_api_path(revision_id: str) -> str:
    return catalog_api.BASE_PATH + "/revisions/" + quote(revision_id, safe="")


def _control_by_id(control_id: str) -> dict[str, Any]:
    return next(ctrl for ctrl in CONTROLS if ctrl["control_id"] == control_id)


def _set_nested(document: dict[str, Any], path: list[str | int], value: Any) -> dict[str, Any]:
    target = copy.deepcopy(document)
    cursor: Any = target
    for step in path[:-1]:
        cursor = cursor[step]
    cursor[path[-1]] = value
    return target


def _assert_no_unit_or_tenant_leak(payload: object, label: str) -> None:
    serialized = json.dumps(payload).lower()
    for token in FORBIDDEN_OUTPUT_TOKENS:
        assert token not in serialized, f"{label}: leaked token {token!r}"
    catalog_api.assert_no_unit_data(payload)
    shell_security.assert_no_private_keys(payload, label)


def _markdown_block(text: str, name: str) -> str:
    begin, end = f"<!-- BEGIN {name} -->", f"<!-- END {name} -->"
    assert text.count(begin) == 1 and text.count(end) == 1, name
    return text.split(begin, 1)[1].split(end, 1)[0].strip("\n")


def _file_sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _verify_browse_fixture(
    fixture: dict[str, Any], store: catalog_api.HardwareCatalogStore
) -> dict[str, int]:
    """Verify every route, query_state, state, and card entry in a browse fixture."""
    for case in fixture["routes"]:
        path = (
            case["path"]
            .replace("{product_handle}", routes.product_handle(fixture["product_id"]))
            .replace("{revision_handle}", routes.revision_handle(fixture["revision_id"]))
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
                routes.assert_shared_plane(match.route, None)

    for case in fixture["query_states"]:
        expected = case["expected"]
        if expected.get("valid"):
            parsed = routes.parse_browse_query(case["query"])
            assert routes.build_browse_query(**parsed) == expected["canonical"], case["id"]
        else:
            with pytest.raises((shell_security.ShellSecurityError, routes.HardwareBrowseContractError)):
                routes.parse_browse_query(case["query"])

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
        _assert_no_unit_or_tenant_leak(state, case["id"])

    for case in fixture["cards"]:
        expected = case["expected"]
        if case["kind"] == "product":
            resp = _serve(store, _product_api_path(fixture[case["subject"]]))
            assert resp.http_status == 200, case["id"]
            card = model.build_product_card(resp.document)
            _assert_no_unit_or_tenant_leak(card, case["id"])
            assert len(card["revisions"]) == expected["revisions"], case["id"]
            assert card["revision_summary"]["unresolved"] == expected["unresolved"], case["id"]
            assert [item["label"] for item in card["tab_order"]] == expected["tab_order_labels"]
            assert card["personal_device"] is expected["personal_device"]
            assert card["unit_data"] == expected["unit_data"]
            assert sum(1 for s in card["product"]["specifications"] if s["present"]) == expected["product_present_specs"]
            assert len(card["product"]["unknown_specifications"]) == expected["product_unknown_specs"]
        elif case["kind"] == "revision":
            resp = _serve(store, _revision_api_path(fixture[case["subject"]]))
            assert resp.http_status == 200, case["id"]
            card = model.build_revision_card(resp.document)
            _assert_no_unit_or_tenant_leak(card, case["id"])
            assert card["status"] == expected["status"], case["id"]
            assert card["label"] == expected["label"], case["id"]
            assert card["resolved"] is expected["resolved"], case["id"]
            assert sum(1 for s in card["specifications"] if s["present"]) == expected["present_specs"]
            assert len(card["unknown_specifications"]) == expected["unknown_specs"]
        else:
            parsed = routes.parse_browse_query(case["query"])
            resp = _serve(store, catalog_api.BASE_PATH + "/products", query=case["query"] or None)
            assert resp.http_status == 200, case["id"]
            view = model.build_product_list(resp.document, category=parsed.get("category"))
            _assert_no_unit_or_tenant_leak(view, case["id"])
            assert len(view["cards"]) == expected["cards"], case["id"]
            assert view["state"] == expected["state"], case["id"]

    return {
        "routes": len(fixture["routes"]),
        "query_states": len(fixture["query_states"]),
        "states": len(fixture["states"]),
        "cards": len(fixture["cards"]),
    }


def _verify_route_case(case: dict[str, Any]) -> None:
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
        assert match.path == expected["normalized_path"], case["id"]
    if "handle_prefix" in expected:
        assert match.handle is not None
        assert match.handle.startswith(expected["handle_prefix"]), case["id"]
        assert shell_security.private_value_kind(match.handle) is None, case["id"]
    routes.assert_shared_plane(match.route, None)


def _verify_query_case(case: dict[str, Any]) -> None:
    expected = case["expected"]
    parsed = routes.parse_browse_query(case["query"])
    assert parsed == expected["parsed"], case["id"]
    assert routes.build_browse_query(**parsed) == expected["canonical"], case["id"]


def _verify_state_case(case: dict[str, Any]) -> None:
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


def _verify_card_case(case: dict[str, Any], store: catalog_api.HardwareCatalogStore) -> None:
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


def _verify_negative_control(control: dict[str, Any], tmp_dir: Path) -> int:
    cid = control["control_id"]
    checked = 0

    if cid == "NC-BROWSE-001-ROUTE-PRIVATE-VALUES-AND-CONTRACT":
        for entry in control["route_cases"]:
            if entry["expected_error"] == "private_value_in_url":
                with pytest.raises(shell_security.ShellSecurityError) as exc_info:
                    routes.match_browse_route(entry["path"])
                assert exc_info.value.code == "private_value_in_url", entry["case_id"]
            else:
                with pytest.raises(routes.HardwareBrowseContractError):
                    routes.match_browse_route(entry["path"])
            checked += 1
        for bad_input in control["empty_handle_inputs"]:
            with pytest.raises(routes.HardwareBrowseContractError):
                routes.product_handle(bad_input)
            with pytest.raises(routes.HardwareBrowseContractError):
                routes.revision_handle(bad_input)
            checked += 1
        return checked

    if cid == "NC-BROWSE-002-SHARED-PLANE-AND-QUERY-REJECTIONS":
        tenant_id = control["tenant_id"]
        for route in routes.ROUTE_SPECS:
            with pytest.raises(shell_security.ShellSecurityError) as exc_info:
                routes.assert_shared_plane(route, tenant_id)
            assert exc_info.value.code == "tenant_context_on_shared_catalog"
            checked += 1
        bad_plane_route = routes.BrowseRouteSpec(
            "private-route",
            "/devices",
            request_context.Plane.PRIVATE_USER_DEVICE,
            "Private",
        )
        with pytest.raises(routes.HardwareBrowseContractError):
            routes.assert_shared_plane(bad_plane_route, None)
        checked += 1
        for entry in control["query_cases"]:
            if entry["expected_error"] == "private_value_in_url":
                with pytest.raises(shell_security.ShellSecurityError) as exc_info:
                    routes.parse_browse_query(entry["query"])
                assert exc_info.value.code == "private_value_in_url", entry["case_id"]
            else:
                with pytest.raises(routes.HardwareBrowseContractError):
                    routes.parse_browse_query(entry["query"])
            checked += 1
        with pytest.raises(routes.HardwareBrowseContractError):
            routes.parse_browse_query(123)  # type: ignore[arg-type]
        checked += 1
        for bad_category in control["invalid_build_categories"]:
            with pytest.raises(routes.HardwareBrowseContractError):
                routes.build_browse_query(bad_category)
            checked += 1
        return checked

    store = _store()
    product_detail = _serve(
        store, _product_api_path("uad-hw-prod:synthetic-silicon/nova-x100")
    ).document
    revision_detail = _serve(
        store, _revision_api_path("uad-hw-rev:synthetic-silicon/nova-x100/a0")
    ).document
    product_list = _serve(store, catalog_api.BASE_PATH + "/products").document

    if cid == "NC-BROWSE-003-UNIT-DATA-AND-PRIVATE-KEY-LEAKS":
        targets = {
            "product_detail": (product_detail, model.build_product_card),
            "revision_detail": (revision_detail, model.build_revision_card),
            "product_list": (product_list, model.build_product_list),
        }
        for entry in control["catalog_leak_mutations"]:
            base_doc, builder = targets[entry["target"]]
            mutated = _set_nested(base_doc, entry["path"], entry["value"])
            with pytest.raises(catalog_api.CatalogLeakError):
                builder(mutated)
            checked += 1
        for entry in control["card_security_mutations"]:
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
            checked += 1
        return checked

    if cid == "NC-BROWSE-004-MODEL-AND-ATTRIBUTION-INTEGRITY":
        targets = {
            "product_detail": (product_detail, model.build_product_card),
            "revision_detail": (revision_detail, model.build_revision_card),
        }
        for entry in control["model_rejections"]:
            base_doc, builder = targets[entry["target"]]
            mutated = _set_nested(base_doc, entry["path"], entry["value"])
            with pytest.raises(model.HardwareBrowseModelError) as exc_info:
                builder(mutated)
            assert entry["expected_substring"] in str(exc_info.value).lower(), entry["case_id"]
            checked += 1
        leak_check = control["raw_server_error_leak_check"]
        state = model.browse_state(
            http_status=leak_check["http_status"],
            document=leak_check["document"],
        )
        serialized = json.dumps(state).lower()
        for token in leak_check["forbidden_tokens"]:
            assert token not in serialized
        checked += 1
        return checked

    if cid == "NC-BROWSE-005-FIXTURE-LOADER-GUARDS":
        for entry in control["mutations"]:
            tmp_dir.mkdir(parents=True, exist_ok=True)
            payload = copy.deepcopy(ST01_FIXTURE)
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
            bad_path = tmp_dir / f"{entry['case_id']}.json"
            bad_path.write_text(json.dumps(payload), encoding="utf-8")
            with pytest.raises(model.HardwareBrowseModelError):
                model.load_fixture(bad_path)
            checked += 1
        return checked

    raise AssertionError(f"unexpected control id: {cid}")


# --- 1. Static deliverables, offline stdlib, secret scan & doc sync -----------


def test_deliverables_prompts_and_static_offline_stdlib_guards() -> None:
    required_files = (
        ROUTES_PATH,
        MODEL_PATH,
        PARENT_FIXTURE_PATH,
        PARENT_TEST_PATH,
        ST01_FIXTURE_PATH,
        CASES_PATH,
        CONTROLS_PATH,
        FIXTURE_README_PATH,
        SIBLING_ST01_TEST_PATH,
        API_FIXTURE_PATH,
        CONTRACT_DOC_PATH,
        THREE_COLLECTIONS_DOC_PATH,
        ADR_0002_PATH,
        T01_PROMPT_PATH,
        ST01_PROMPT_PATH,
        ST02_PROMPT_PATH,
    )
    for path in required_files:
        assert path.is_file(), f"missing required file: {path.relative_to(ROOT)}"

    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()
    assert not (FIXTURE_DIR / "__init__.py").exists()

    # Both parent and ST01 implementations must be stdlib-only + internal modules (no network/DB).
    for py_path in (ROUTES_PATH, MODEL_PATH):
        tree = ast.parse(py_path.read_text(encoding="utf-8"), filename=str(py_path))
        imported_roots: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    imported_roots.add(alias.name.split(".")[0])
            elif isinstance(node, ast.ImportFrom) and node.module:
                imported_roots.add(node.module.split(".")[0])
        forbidden_hits = imported_roots & FORBIDDEN_RUNTIME_IMPORTS
        assert not forbidden_hits, f"{py_path.name} imports forbidden modules {sorted(forbidden_hits)}"

    # Secret / credential scan across ST01 fixtures and parent fixtures.
    for scan_path in (
        ST01_FIXTURE_PATH,
        CASES_PATH,
        CONTROLS_PATH,
        FIXTURE_README_PATH,
        PARENT_FIXTURE_PATH,
    ):
        text = scan_path.read_text(encoding="utf-8")
        for pat in SECRET_PATTERNS:
            assert not pat.search(text), f"{scan_path.name} matched secret pattern {pat.pattern}"

    # Verify sys.modules registration pattern.
    assert sys.modules["uad_e15_wp05_st02_routes"] is routes
    assert sys.modules["uad_e15_wp05_st02_model"] is model


def test_contract_doc_tables_and_read_only_boundary_match_code() -> None:
    assert _markdown_block(CONTRACT_DOC, "ROUTE TABLE") == routes.render_route_table()
    assert _markdown_block(CONTRACT_DOC, "CASE TABLE") == model.render_case_table(PARENT_FIXTURE)
    assert _markdown_block(CONTRACT_DOC, "CASE TABLE") == model.render_case_table(ST01_FIXTURE)
    assert "PostgreSQL separates user_data, hardware_catalog, and software_catalog" in (
        ST02_PROMPT_PATH.read_text(encoding="utf-8")
    )
    assert "hardware_catalog" in THREE_COLLECTIONS_DOC
    assert "Unknown revisions remain unknown until evidenced." in THREE_COLLECTIONS_DOC
    assert "Passive adapters read permitted inventory" in ADR_0002_DOC


# --- 2. Positive cases against parent & ST01 fixtures -------------------------


def test_parent_and_st01_browse_fixtures_verify_without_mutation() -> None:
    tracked_paths = (
        ROUTES_PATH,
        MODEL_PATH,
        PARENT_FIXTURE_PATH,
        ST01_FIXTURE_PATH,
        CASES_PATH,
        CONTROLS_PATH,
        CONTRACT_DOC_PATH,
    )
    before_digests = {path: _file_sha256(path) for path in tracked_paths}

    api_store = _api_fixture_store()
    assert len(api_store.products()) == 2
    assert len(api_store.revisions()) == 4

    parent_counts = _verify_browse_fixture(PARENT_FIXTURE, api_store)
    st01_counts = _verify_browse_fixture(ST01_FIXTURE, api_store)
    assert parent_counts == st01_counts == {
        "routes": 9,
        "query_states": 9,
        "states": 8,
        "cards": 5,
    }

    after_digests = {path: _file_sha256(path) for path in tracked_paths}
    assert after_digests == before_digests


@pytest.mark.parametrize(
    "case", CASES_DATA["route_cases"], ids=[c["id"] for c in CASES_DATA["route_cases"]]
)
def test_st01_route_cases(case: dict[str, Any]) -> None:
    _verify_route_case(case)


@pytest.mark.parametrize(
    "case", CASES_DATA["query_cases"], ids=[c["id"] for c in CASES_DATA["query_cases"]]
)
def test_st01_query_cases(case: dict[str, Any]) -> None:
    _verify_query_case(case)


@pytest.mark.parametrize(
    "case", CASES_DATA["state_cases"], ids=[c["id"] for c in CASES_DATA["state_cases"]]
)
def test_st01_state_cases(case: dict[str, Any]) -> None:
    _verify_state_case(case)


@pytest.mark.parametrize(
    "case", CASES_DATA["card_cases"], ids=[c["id"] for c in CASES_DATA["card_cases"]]
)
def test_st01_card_cases(case: dict[str, Any]) -> None:
    _verify_card_case(case, _store())


def test_st01_keyboard_navigation_and_wcag_a11y_contract() -> None:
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

    shell_compatible = {
        **contract,
        "status_politeness": dict(shell_a11y.STATUS_POLITENESS),
        "focus_targets": dict(shell_a11y.FOCUS_TARGETS),
    }
    assert shell_a11y.validate_a11y_contract(shell_compatible) == ()

    store = _store()
    detail = _serve(store, _product_api_path("uad-hw-prod:synthetic-silicon/nova-x100")).document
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


# --- 3. Package-specific invariant checks -------------------------------------


def test_invariant_cards_show_catalog_evidence_and_unknown_specs_without_serial_or_personal_devices() -> None:
    """Verify the package invariant across all synthetic catalog subjects."""
    store = _store()

    # 1) API index metadata confirms shared_catalog, read-only, explicit unknown, unit_data denied.
    index_resp = _serve(store, catalog_api.BASE_PATH)
    assert index_resp.http_status == 200
    assert index_resp.document["plane"] == "shared_catalog"
    assert index_resp.document["read_only"] is True
    assert index_resp.document["unit_data"] == "denied"
    assert "unknown" in index_resp.document["unknown_fields"]

    # 2) Product cards keep product facts, evidenced revisions, and unresolved revisions separate.
    for product in store.products():
        pid = product["id"]
        detail_resp = _serve(store, _product_api_path(pid))
        assert detail_resp.http_status == 200
        card = model.build_product_card(detail_resp.document)
        _assert_no_unit_or_tenant_leak(card, pid)

        assert card["card_kind"] == "hardware_product"
        assert card["collection"] == "hardware_catalog"
        assert card["unit_data"] == "excluded"
        assert card["personal_device"] is False
        assert routes.PRODUCT_HANDLE_PATTERN.fullmatch(card["handle"])
        assert pid not in card["handle"]
        assert pid not in card["path"]

        # Product evidence edges always carry required lineage fields.
        assert card["product"]["evidence"]
        for edge in card["product"]["evidence"]:
            assert {"kind", "source", "rights", "terms", "retrieved_at"} <= set(edge)

        # Every product specification is either present-with-evidence or explicit unknown (no inference).
        product_present_names: set[str] = set()
        for spec in card["product"]["specifications"]:
            if spec["present"]:
                product_present_names.add(spec["name"])
                assert spec["evidence"]
                assert spec["value_status"] in {"published", "measured", "unknown"}
                if spec["value_status"] == "unknown":
                    assert spec["value"] is None
                    assert spec["display"] == "unknown"
            else:
                assert spec["value"] is None
                assert spec["value_status"] == "unknown"
                assert spec["display"] == "unknown"
                assert spec["evidence"] == []
                assert spec["name"] in card["product"]["unknown_specifications"]

        # Revision facts stay strictly scoped to revisions; unresolved stays explicit.
        revision_present_names: set[str] = set()
        for rev in card["revisions"]:
            assert routes.REVISION_HANDLE_PATTERN.fullmatch(rev["handle"])
            assert rev["evidence"]
            if rev["resolved"]:
                assert rev["status"] == "evidenced"
                assert isinstance(rev["label"], str) and rev["label"]
                assert rev["caveat"] is None
            else:
                assert rev["status"] == "unresolved"
                assert rev["label"] is None
                assert rev["title"] == "Revision unresolved"
                assert isinstance(rev["caveat"], str) and rev["caveat"]
            for spec in rev["specifications"]:
                if spec["present"]:
                    revision_present_names.add(spec["name"])
                    assert spec["evidence"]
                else:
                    assert spec["value"] is None
                    assert spec["value_status"] == "unknown"
                    assert spec["evidence"] == []
                    assert spec["name"] in rev["unknown_specifications"]
        assert not (product_present_names & revision_present_names)

    # 3) Product list view keeps pagination cursor out of URLs and exposes zero unit/personal data.
    list_resp = _serve(store, catalog_api.BASE_PATH + "/products", query="limit=2")
    assert list_resp.http_status == 200
    list_view = model.build_product_list(list_resp.document)
    _assert_no_unit_or_tenant_leak(list_view, "list-paginated")
    assert list_view["collection"] == "hardware_catalog"
    assert list_view["unit_data"] == "excluded"
    assert list_view["pagination"]["in_url"] is False
    assert list_view["pagination"]["next_cursor"]


# --- 4. Negative controls & fail-closed boundary guards -----------------------


@pytest.mark.parametrize(
    "control", CONTROLS, ids=[c["control_id"] for c in CONTROLS]
)
def test_st01_negative_controls_fail_closed(control: dict[str, Any]) -> None:
    with tempfile.TemporaryDirectory() as directory:
        checked = _verify_negative_control(control, Path(directory))
        assert checked > 0


def test_additional_boundary_and_api_negative_controls() -> None:
    store = _store()

    # Over-length category query value (> MAX_QUERY_VALUE_LENGTH) rejected.
    with pytest.raises(routes.HardwareBrowseContractError):
        routes.parse_browse_query("category=" + "a" * (routes.MAX_QUERY_VALUE_LENGTH + 1))

    # Empty product/revision detail structures and malformed sub-objects fail closed.
    for bad_payload in ([], {"product": {}}, {"product": {"id": "p"}, "revisions": [], "specifications": [{"present": True}]}):
        with pytest.raises(model.HardwareBrowseModelError):
            model.build_product_card(bad_payload)  # type: ignore[arg-type]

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

    # Evidence items must be non-empty list of objects.
    detail = copy.deepcopy(
        _serve(store, _product_api_path("uad-hw-prod:synthetic-silicon/nova-x100")).document
    )
    detail["product"]["evidence"] = ["not-an-object"]
    with pytest.raises(model.HardwareBrowseModelError):
        model.build_product_card(detail)

    # E13-09 shared-plane API guards: reject PRIVATE_USER_DEVICE plane, tenant_id, POST, and missing scope.
    private_plane_resp = _serve(
        store,
        catalog_api.BASE_PATH + "/products",
        plane=request_context.Plane.PRIVATE_USER_DEVICE,
        tenant_id="aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
    )
    assert private_plane_resp.http_status == 403
    assert model.browse_state(
        http_status=private_plane_resp.http_status, document=private_plane_resp.document
    )["status"] == "denied"

    with pytest.raises(request_context.ContractValidationError):
        _serve(
            store,
            catalog_api.BASE_PATH + "/products",
            tenant_id="aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
        )

    post_resp = _serve(store, catalog_api.BASE_PATH + "/products", method="POST")
    assert post_resp.http_status == 403
    assert post_resp.document["code"] == "UAD_AUTH_FORBIDDEN"

    no_scope_resp = _serve(store, catalog_api.BASE_PATH + "/products", scopes=set())
    assert no_scope_resp.http_status == 403

    # HardwareCatalogStore rejects unit/serial fields in catalog dataset.
    bad_catalog = copy.deepcopy(CASES_DATA["catalog"])
    bad_catalog["products"][0]["serial_number"] = "EXAMPLE-SYNTHETIC-SERIAL"
    with pytest.raises(catalog_api.CatalogAPIError):
        catalog_api.HardwareCatalogStore(bad_catalog)

    # Non-cleared external evidence rights are rejected at store load time AND at serve time.
    restricted_catalog = copy.deepcopy(CASES_DATA["catalog"])
    restricted_catalog["products"][0]["evidence"][0]["rights"] = "restricted"
    with pytest.raises(catalog_api.CatalogAPIError, match="rights not cleared"):
        catalog_api.HardwareCatalogStore(restricted_catalog)

    restricted_store = copy.deepcopy(store)
    restricted_store._products["uad-hw-prod:synthetic-silicon/nova-x100"]["evidence"][0][
        "rights"
    ] = "restricted"
    restricted_resp = _serve(
        restricted_store,
        _product_api_path("uad-hw-prod:synthetic-silicon/nova-x100"),
    )
    assert restricted_resp.http_status == 500
    state = model.browse_state(
        http_status=restricted_resp.http_status, document=restricted_resp.document
    )
    assert state["status"] == "error"
    assert state["code"] == "UAD_INTERNAL"
    assert state["retryable"] is False
    assert "restricted" not in json.dumps(state).lower()


# --- 5. Scoped verification report & explicit unexercised capabilities --------


def build_contract_verification_report() -> dict[str, Any]:
    """Execute the ST02 verification checks offline and return a deterministic report."""
    with (
        unittest.mock.patch.object(
            socket, "socket", side_effect=AssertionError("offline report: no sockets")
        ),
        unittest.mock.patch.object(
            socket, "create_connection", side_effect=AssertionError("offline report: no network")
        ),
        unittest.mock.patch.object(
            urllib.request, "urlopen", side_effect=AssertionError("offline report: no HTTP")
        ),
        tempfile.TemporaryDirectory() as tmp_str,
    ):
        tmp_dir = Path(tmp_str)
        api_store = _api_fixture_store()
        st01_store = _store()

        parent_counts = _verify_browse_fixture(PARENT_FIXTURE, api_store)
        st01_counts = _verify_browse_fixture(ST01_FIXTURE, api_store)

        for case in CASES_DATA["route_cases"]:
            _verify_route_case(case)
        for case in CASES_DATA["query_cases"]:
            _verify_query_case(case)
        for case in CASES_DATA["state_cases"]:
            _verify_state_case(case)
        for case in CASES_DATA["card_cases"]:
            _verify_card_case(case, st01_store)

        negative_checks = 0
        for idx, control in enumerate(CONTROLS):
            negative_checks += _verify_negative_control(control, tmp_dir / f"neg_{idx}")

    return {
        "work_item": WORK_ITEM_ID,
        "issue": ISSUE_NUMBER,
        "parent_work_item": PARENT_WORK_ITEM_ID,
        "parent_issue": PARENT_ISSUE_NUMBER,
        "sibling_work_item": SIBLING_WORK_ITEM_ID,
        "sibling_issue": SIBLING_ISSUE_NUMBER,
        "command": COMMAND_STRING,
        "expected_exit_code": 0,
        "invariant": PACKAGE_INVARIANT,
        "offline_only": True,
        "synthetic_only": True,
        "live_browser_verified": False,
        "live_network_verified": False,
        "read_only_shared_plane": True,
        "passive_discovery_only": True,
        "operational_approval_granted": False,
        "passed": True,
        "dispositions": {
            "offline_contract_checks": "observed_pass",
            "unrecorded_catalog_specs": "unknown",
            "live_browser_dom_and_http_transport": "not_run",
            "compute_participation_and_unit_writes": "not_supported",
        },
        "assertions": {
            "parent_fixture_checks": sum(parent_counts.values()),
            "st01_browse_fixture_checks": sum(st01_counts.values()),
            "st01_route_cases_verified": len(CASES_DATA["route_cases"]),
            "st01_query_cases_verified": len(CASES_DATA["query_cases"]),
            "st01_state_cases_verified": len(CASES_DATA["state_cases"]),
            "st01_card_cases_verified": len(CASES_DATA["card_cases"]),
            "st01_negative_control_groups": len(CONTROLS),
            "st01_negative_assertions_verified": negative_checks,
            "synthetic_products_verified": len(st01_store.products()),
            "synthetic_revisions_verified": len(st01_store.revisions()),
        },
        "exercised_capabilities": [
            "shared_catalog_opaque_handle_routing",
            "public_category_query_canonicalization_and_cursor_exclusion",
            "product_vs_revision_fact_separation_with_two_evidenced_revisions",
            "explicit_unresolved_revision_null_label_and_caveat",
            "catalog_evidence_lineage_and_explicit_unknown_specifications",
            "fail_closed_unit_serial_tenant_and_private_key_leak_guards",
            "shell_boundary_states_and_sanitized_error_announcements",
            "wcag_2_2_aa_landmarks_headings_list_roles_and_keyboard_tab_order",
        ],
        "unexercised_capabilities": [dict(item) for item in UNEXERCISED_CAPABILITIES],
    }


def test_scoped_verification_report_and_unexercised_capabilities() -> None:
    report = build_contract_verification_report()
    assert report["work_item"] == WORK_ITEM_ID
    assert report["issue"] == ISSUE_NUMBER
    assert report["parent_work_item"] == PARENT_WORK_ITEM_ID
    assert report["parent_issue"] == PARENT_ISSUE_NUMBER
    assert report["sibling_work_item"] == SIBLING_WORK_ITEM_ID
    assert report["sibling_issue"] == SIBLING_ISSUE_NUMBER
    assert report["command"] == COMMAND_STRING
    assert report["expected_exit_code"] == 0
    assert report["invariant"] == PACKAGE_INVARIANT
    assert report["offline_only"] is True
    assert report["synthetic_only"] is True
    assert report["live_browser_verified"] is False
    assert report["live_network_verified"] is False
    assert report["read_only_shared_plane"] is True
    assert report["passive_discovery_only"] is True
    assert report["operational_approval_granted"] is False
    assert report["passed"] is True

    assert report["dispositions"] == {
        "offline_contract_checks": "observed_pass",
        "unrecorded_catalog_specs": "unknown",
        "live_browser_dom_and_http_transport": "not_run",
        "compute_participation_and_unit_writes": "not_supported",
    }

    assert report["assertions"] == {
        "parent_fixture_checks": 31,
        "st01_browse_fixture_checks": 31,
        "st01_route_cases_verified": 6,
        "st01_query_cases_verified": 5,
        "st01_state_cases_verified": 11,
        "st01_card_cases_verified": 9,
        "st01_negative_control_groups": 5,
        "st01_negative_assertions_verified": 62,
        "synthetic_products_verified": 3,
        "synthetic_revisions_verified": 6,
    }

    unexercised = report["unexercised_capabilities"]
    assert len(unexercised) == len(UNEXERCISED_CAPABILITIES) == 5
    dispositions_seen = {item["disposition"] for item in unexercised}
    assert dispositions_seen == {"unknown", "not_run", "not_supported"}

    for item in unexercised:
        assert item["capability_id"].startswith("UNEXERCISED-")
        assert item["capability"].strip()
        assert item["owner_or_boundary"].strip()
        assert item["reason"].strip()
        evidence_path = ROOT / item["evidence_ref"]
        assert evidence_path.exists(), item["evidence_ref"]
        assert item["contract_keyword"] in evidence_path.read_text(encoding="utf-8"), (
            item["capability_id"]
        )

    serialized = json.dumps(report)
    assert "/Users/" not in serialized
    assert "/home/" not in serialized
    assert json.loads(serialized) == report
