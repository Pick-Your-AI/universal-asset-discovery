"""Offline stdlib-only contract verification suite for UAD-E15-WP07-T01-ST02 (#1122).

Executes all contract checks for ``docs/architecture/contracts/e15-07-software-browse.md``
and parent T01 dashboard modules (``apps/dashboard/software/browse/software_browse_model.py``,
``apps/dashboard/software/browse/software_browse_routes.py``, #1092) against both the
parent T01 fixture (``apps/dashboard/software/browse/fixtures.json``) and the sibling ST01
synthetic fixture suite (``tests/fixtures/uad/e15/software/browse/``, #1121), using
Python 3.12+ standard library only (plus pytest), 100% offline.

Package-specific invariant verified:
    Distinguish release/channel/package ecosystem and unverified licenses;
    no installation counts by default.

Records deterministic verification output, assertions, explicit
``unknown`` / ``not_run`` / ``not_supported`` dispositions, and explicit
unexercised capabilities without mutating existing parent code, receipts, or docs.
"""

from __future__ import annotations

import ast
import contextlib
import copy
import importlib.util
import json
from pathlib import Path
import re
import socket
import subprocess
import sys
import tempfile
from typing import Any, Iterator
import unittest.mock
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

WORK_ITEM_ID = "UAD-E15-WP07-T01-ST02"
ISSUE_NUMBER = 1122
PARENT_WORK_ITEM_ID = "UAD-E15-WP07-T01"
PARENT_ISSUE_NUMBER = 1092
SIBLING_WORK_ITEM_ID = "UAD-E15-WP07-T01-ST01"
SIBLING_ISSUE_NUMBER = 1121

PACKAGE_INVARIANT = (
    "Distinguish release/channel/package ecosystem and unverified licenses; "
    "no installation counts by default."
)

DISPOSITION_STATES: tuple[str, ...] = (
    "observed_pass",
    "not_run",
    "not_supported",
    "unknown",
)

T01_DIR = ROOT / "apps" / "dashboard" / "software" / "browse"
T01_MODEL_PATH = T01_DIR / "software_browse_model.py"
T01_ROUTES_PATH = T01_DIR / "software_browse_routes.py"
T01_FIXTURE_PATH = T01_DIR / "fixtures.json"
T01_TEST_PATH = T01_DIR / "test_dashboard_software_browse.py"

FIXTURE_DIR = ROOT / "tests" / "fixtures" / "uad" / "e15" / "software" / "browse"
ST01_BROWSE_FIXTURE_PATH = FIXTURE_DIR / "fixtures.json"
ST01_CASES_PATH = FIXTURE_DIR / "cases.json"
ST01_CONTROLS_PATH = FIXTURE_DIR / "negative-controls.json"
ST01_README_PATH = FIXTURE_DIR / "README.md"

ST01_TEST_PATH = ROOT / "tests" / "contracts" / "test_e15_wp07_st01_software_catalog_browser.py"
CONTRACT_DOC_PATH = ROOT / "docs" / "architecture" / "contracts" / "e15-07-software-browse.md"
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"
T01_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E15-WP07-T01.md"
ST02_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E15-WP07-T01-ST02.md"

SECRET = b"synthetic-e15-wp07-st02-verify-cursor-key"
TENANT_A = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"

FORBIDDEN_RUNTIME_IMPORTS: frozenset[str] = frozenset(
    {
        "aiohttp",
        "asyncpg",
        "ftplib",
        "httpx",
        "playwright",
        "psycopg",
        "psycopg2",
        "requests",
        "selenium",
        "smtplib",
        "urllib3",
    }
)

KEY_MATERIAL_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"),
    re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}"),
    re.compile(r"sk[-_]live_[A-Za-z0-9]{10,}"),
    re.compile(r"rk[-_]live_[A-Za-z0-9]{10,}"),
    re.compile(r"AIza[0-9A-Za-z_-]{20,}"),
    re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),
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

UNEXERCISED_CAPABILITIES: tuple[dict[str, Any], ...] = (
    {
        "capability_id": "UNEXERCISED-BROWSER-DOM-CSS-CONTRAST",
        "disposition": "not_run",
        "area": "Live browser DOM, CSS rendering, and measured color contrast",
        "verified_offline": False,
        "detail": (
            "The offline verification suite inspects the WCAG 2.2 AA semantic contract "
            "dictionary; no live browser, DOM tree, or computed CSS contrast measurement runs here."
        ),
        "evidence_ref": "docs/architecture/contracts/e15-07-software-browse.md",
        "contract_keyword": "No browser, DOM or CSS rendering",
    },
    {
        "capability_id": "UNEXERCISED-LIVE-API-TRANSPORT",
        "disposition": "not_run",
        "area": "Live HTTP transport against a running E13-10 software catalog API server",
        "verified_offline": False,
        "detail": (
            "All API documents come from in-process E13-10 synthetic store calls over recorded "
            "fixtures rather than live HTTP requests across a network socket."
        ),
        "evidence_ref": "docs/architecture/contracts/e15-07-software-browse.md",
        "contract_keyword": "No live API calls",
    },
    {
        "capability_id": "UNEXERCISED-SHELL-CURSOR-PAGINATION-INTERACTION",
        "disposition": "not_run",
        "area": "Interactive shell-state cursor paging across multi-page API responses",
        "verified_offline": False,
        "detail": (
            "Pagination cursor retention in shell memory (in_url: false) is asserted structurally, "
            "while interactive multi-page navigation across live cursor tokens remains shell-state work."
        ),
        "evidence_ref": "docs/architecture/contracts/e15-07-software-browse.md",
        "contract_keyword": "Pagination interaction across the API cursor",
    },
    {
        "capability_id": "UNEXERCISED-PLATFORM-MATRIX-VERIFICATION",
        "disposition": "unknown",
        "area": "Cross-platform support matrix status in project/platform-matrix.yaml",
        "verified_offline": False,
        "detail": (
            "Target platform verification status in project/platform-matrix.yaml remains explicitly "
            "not-yet-verified and is not inferred from offline model checks."
        ),
        "evidence_ref": "docs/architecture/contracts/e15-07-software-browse.md",
        "contract_keyword": "not-yet-verified",
    },
    {
        "capability_id": "UNEXERCISED-THREE-COLLECTIONS-DB-AND-COMPUTE-OPT-IN",
        "disposition": "not_supported",
        "area": "Live PostgreSQL schema separation and passive-to-compute opt-in runtime",
        "verified_offline": False,
        "detail": (
            "PostgreSQL user_data/hardware_catalog/software_catalog runtime enforcement and "
            "passive-discovery compute opt-in transitions are outside this offline dashboard contract suite."
        ),
        "evidence_ref": "docs/architecture/three-collections.md",
        "contract_keyword": "software_catalog",
    },
)


def _load_isolated_module(module_name: str, file_path: Path) -> Any:
    """Load a module with a unique sys.modules key before executing it."""
    existing = sys.modules.get(module_name)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(module_name, file_path)
    assert spec is not None and spec.loader is not None, f"cannot load {file_path}"
    mod = importlib.util.module_from_spec(spec)
    sys.modules[module_name] = mod
    spec.loader.exec_module(mod)
    return mod


@contextlib.contextmanager
def _offline_guard() -> Iterator[None]:
    """Fail immediately if code attempts network socket connections or subprocesses."""
    with (
        unittest.mock.patch.object(
            socket,
            "create_connection",
            side_effect=AssertionError("offline contract test forbids network sockets"),
        ),
        unittest.mock.patch.object(
            subprocess,
            "run",
            side_effect=AssertionError("offline contract test forbids subprocess execution"),
        ),
    ):
        yield


T01_FIXTURE: dict[str, Any] = model.load_fixture(T01_FIXTURE_PATH)
ST01_BROWSE_FIXTURE: dict[str, Any] = model.load_fixture(ST01_BROWSE_FIXTURE_PATH)
ST01_CASES: dict[str, Any] = json.loads(ST01_CASES_PATH.read_text(encoding="utf-8"))
ST01_CONTROLS_DOC: dict[str, Any] = json.loads(ST01_CONTROLS_PATH.read_text(encoding="utf-8"))
ST01_CONTROLS: list[dict[str, Any]] = ST01_CONTROLS_DOC["controls"]
CONTRACT_DOC: str = CONTRACT_DOC_PATH.read_text(encoding="utf-8")

NOW: int = ST01_CASES["now"]
REQUEST_ID: str = ST01_CASES["request_id"]


def _store(catalog: dict[str, Any] | None = None) -> catalog_api.SoftwareCatalogStore:
    if catalog is None:
        catalog = ST01_CASES["catalog"]
    return catalog_api.SoftwareCatalogStore(catalog)


def _api_fixture_store(browse_fixture: dict[str, Any]) -> catalog_api.SoftwareCatalogStore:
    api_path = ROOT / browse_fixture["api_fixture"]
    return catalog_api.SoftwareCatalogStore(catalog_api.load_fixture(api_path)["catalog"])


def _serve(
    store: catalog_api.SoftwareCatalogStore,
    path: str,
    query: str | dict[str, Any] | None = None,
    *,
    method: str = "GET",
    plane: request_context.Plane = request_context.Plane.SHARED_CATALOG,
    tenant_id: str | None = None,
    scopes: set[str] | None = None,
) -> catalog_api.CatalogResponse:
    ctx = request_context.RequestContext(
        request_id=REQUEST_ID,
        plane=plane,
        tenant_id=tenant_id,
    )
    return catalog_api.serve(
        store,
        method=method,
        path=path,
        context=ctx,
        principal_kind=boundaries.PrincipalKind.INTERACTIVE_USER,
        scopes={"catalog:read"} if scopes is None else scopes,
        secret=SECRET,
        query=query,
        now=NOW,
    )


def _product_api_path(product_id: str) -> str:
    return catalog_api.BASE_PATH + "/products/" + quote(product_id, safe="")


def _release_api_path(release_id: str) -> str:
    return catalog_api.BASE_PATH + "/releases/" + quote(release_id, safe="")


_PACKAGES_API_PATH = catalog_api.BASE_PATH + "/packages"


def _block(text: str, name: str) -> str:
    begin, end = f"<!-- BEGIN {name} -->", f"<!-- END {name} -->"
    assert text.count(begin) == 1 and text.count(end) == 1, name
    return text.split(begin, 1)[1].split(end, 1)[0].strip("\n")


def _set_nested(document: dict[str, Any], path: list[str | int], value: Any) -> dict[str, Any]:
    target = copy.deepcopy(document)
    cursor: Any = target
    for step in path[:-1]:
        cursor = cursor[step]
    cursor[path[-1]] = value
    return target


def _assert_no_unit_or_count_leak(payload: Any, label: str) -> None:
    serialized = json.dumps(payload).lower()
    for token in FORBIDDEN_OUTPUT_TOKENS:
        assert token not in serialized, f"{label}: leaked token {token!r}"
    catalog_api.assert_no_unit_data(payload)
    shell_security.assert_no_private_keys(payload, label)


def _imported_roots(source_text: str) -> set[str]:
    tree = ast.parse(source_text)
    roots: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                roots.add(alias.name.split(".")[0])
        elif isinstance(node, ast.ImportFrom) and node.module:
            roots.add(node.module.split(".")[0])
    return roots


# --- 1. Deliverable layout, stdlib-only hygiene & contract doc sync ----------


def test_deliverables_hygiene_and_stdlib_only_imports() -> None:
    """Verify parent T01, sibling ST01, and contract artifacts exist and remain stdlib-only."""
    required_files = (
        T01_MODEL_PATH,
        T01_ROUTES_PATH,
        T01_FIXTURE_PATH,
        T01_TEST_PATH,
        ST01_BROWSE_FIXTURE_PATH,
        ST01_CASES_PATH,
        ST01_CONTROLS_PATH,
        ST01_README_PATH,
        ST01_TEST_PATH,
        CONTRACT_DOC_PATH,
        THREE_COLLECTIONS_PATH,
        T01_PROMPT_PATH,
        ST02_PROMPT_PATH,
    )
    for path in required_files:
        assert path.is_file(), f"missing artifact: {path.relative_to(ROOT)}"

    # Repo convention guards: no __init__.py under tests/contracts or fixture dir, no top-level db/.
    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()
    assert not (FIXTURE_DIR / "__init__.py").exists()
    assert not (ROOT / "db").exists()

    for py_path in (T01_MODEL_PATH, T01_ROUTES_PATH, T01_TEST_PATH, ST01_TEST_PATH, Path(__file__)):
        roots = _imported_roots(py_path.read_text(encoding="utf-8"))
        disallowed = roots & FORBIDDEN_RUNTIME_IMPORTS
        assert not disallowed, f"{py_path.relative_to(ROOT)} imports forbidden {sorted(disallowed)}"

    # Confirm fixture files carry no leaked credentials or local machine paths.
    local_path_re = re.compile(r"(?i)(?:/Users/|/home/|C:\\\\?Users\\\\?)")
    for fixture_path in (
        T01_FIXTURE_PATH,
        ST01_BROWSE_FIXTURE_PATH,
        ST01_CASES_PATH,
        ST01_CONTROLS_PATH,
        ST01_README_PATH,
    ):
        text = fixture_path.read_text(encoding="utf-8")
        for rx in KEY_MATERIAL_PATTERNS:
            assert not rx.search(text), f"secret-like pattern in {fixture_path.name}"
        assert not local_path_re.search(text), f"local path in {fixture_path.name}"

    assert ST01_CASES["synthetic"] is True
    assert ST01_CASES["synthetic_only"] is True
    assert ST01_CASES["contains_real_pii_or_serials"] is False
    assert ST01_CONTROLS_DOC["synthetic"] is True
    assert ST01_CONTROLS_DOC["synthetic_only"] is True
    assert ST01_CONTROLS_DOC["contains_real_pii_or_serials"] is False


def test_isolated_module_loading_uses_unique_st02_keys() -> None:
    """Verify isolated importlib loading registers uad_e15_wp07_st02_* keys cleanly."""
    mod_parent = _load_isolated_module(
        "uad_e15_wp07_st02_parent_tests", T01_TEST_PATH
    )
    mod_st01 = _load_isolated_module(
        "uad_e15_wp07_st02_st01_tests", ST01_TEST_PATH
    )
    assert "uad_e15_wp07_st02_parent_tests" in sys.modules
    assert "uad_e15_wp07_st02_st01_tests" in sys.modules
    assert callable(mod_parent.test_edition_release_package_and_license_stay_distinct)
    assert callable(mod_st01.test_duplicate_publisher_names_stay_distinct_by_id)


def test_contract_doc_tables_and_prompt_references_match() -> None:
    """Verify docs/architecture/contracts/e15-07-software-browse.md matches live code & fixtures."""
    assert _block(CONTRACT_DOC, "ROUTE TABLE") == routes.render_route_table()
    assert _block(CONTRACT_DOC, "CASE TABLE") == model.render_case_table(T01_FIXTURE)
    assert "UAD-E15-WP07-T01" in CONTRACT_DOC
    assert "#1121" in CONTRACT_DOC
    assert "#1122" in CONTRACT_DOC

    st02_prompt = ST02_PROMPT_PATH.read_text(encoding="utf-8")
    assert PACKAGE_INVARIANT in st02_prompt
    assert "Distinguish release/channel/package ecosystem and unverified licenses" in st02_prompt


# --- 2. Positive verification: browse fixtures, routes, states, cards -------


def _run_browse_fixture_suite(browse_fixture: dict[str, Any]) -> dict[str, int]:
    """Execute one load_fixture-validated browse fixture offline and return counts."""
    store = _api_fixture_store(browse_fixture)
    route_count = 0
    for case in browse_fixture["routes"]:
        path = (
            case["path"]
            .replace("{product_handle}", routes.product_handle(browse_fixture["product_id"]))
            .replace("{release_handle}", routes.release_handle(browse_fixture["release_id"]))
            .replace("{package_handle}", routes.package_handle(browse_fixture["package_purl"]))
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
        route_count += 1

    query_count = 0
    for case in browse_fixture["query_states"]:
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
        query_count += 1

    state_count = 0
    for case in browse_fixture["states"]:
        state = model.software_browse_state(
            http_status=case.get("http_status"),
            document=case.get("document"),
            elapsed_ms=case.get("elapsed_ms", 0),
        )
        assert state["status"] == case["expected"]["status"], case["id"]
        _assert_no_unit_or_count_leak(state, case["id"])
        state_count += 1

    card_count = 0
    for case in browse_fixture["cards"]:
        expected = case["expected"]
        if case["kind"] == "product":
            resp = _serve(store, _product_api_path(browse_fixture[case["subject"]]))
            assert resp.http_status == 200
            card = model.build_product_card(resp.document)
            _assert_no_unit_or_count_leak(card, case["id"])
            assert len(card["editions"]) == expected["editions"]
            assert len(card["releases"]) == expected["releases"]
            assert (
                card["channel_summary"]["same_version_in_multiple_editions"]
                is expected["same_version_multiple_editions"]
            )
        elif case["kind"] == "release":
            params = (
                routes.parse_browse_query(case.get("query"), route_name="release-detail")
                if case.get("query")
                else {}
            )
            resp = _serve(store, _release_api_path(browse_fixture[case["subject"]]))
            assert resp.http_status == 200
            card = model.build_release_card(resp.document, **params)
            _assert_no_unit_or_count_leak(card, case["id"])
            assert len(card["packages"]) == expected["packages"]
        elif case["kind"] == "package":
            resp = _serve(store, _PACKAGES_API_PATH, query={"purl": browse_fixture[case["subject"]]})
            assert resp.http_status == 200
            card = model.build_package_card(resp.document)
            _assert_no_unit_or_count_leak(card, case["id"])
            assert card["package"]["ecosystem"] == expected["ecosystem"]
        else:
            raw_q = case.get("query") or ""
            q_dict = dict(item.split("=", 1) for item in raw_q.split("&")) if raw_q else None
            resp = _serve(store, catalog_api.BASE_PATH + "/products", query=q_dict)
            assert resp.http_status == 200
            view = model.build_software_list(resp.document)
            _assert_no_unit_or_count_leak(view, case["id"])
            assert len(view["cards"]) == expected["cards"]
            assert view["state"] == expected["state"]
        card_count += 1

    dataset_count = 0
    base_dataset = catalog_api.load_fixture(ROOT / browse_fixture["api_fixture"])["catalog"]
    for case in browse_fixture["dataset_cases"]:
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
            assert len({c["product"]["publisher_id"] for c in cards}) == expected["distinct_publisher_ids"]
        elif "license_state" in expected:
            card = model.build_release_card(
                _serve(patched_store, _release_api_path(browse_fixture["release_id"])).document
            )
            assert card["license_summary"]["state"] == expected["license_state"]
            assert len(card["license_claims"]) == expected["license_claims"]
            assert card["license_summary"]["unknown"] is expected["license_unknown"]
            assert card["license_summary"]["caveat"]
        else:
            card = model.build_release_card(
                _serve(patched_store, _release_api_path(browse_fixture["release_id"])).document
            )
            mismatches = sum(1 for pkg in card["packages"] if pkg["platform_ecosystem_mismatch"])
            assert mismatches == expected["mismatch_packages"]
        dataset_count += 1

    return {
        "routes": route_count,
        "query_states": query_count,
        "states": state_count,
        "cards": card_count,
        "dataset_cases": dataset_count,
    }


def test_parent_and_st01_browse_fixtures_pass_offline() -> None:
    """Verify both apps/dashboard/.../fixtures.json and tests/fixtures/.../fixtures.json pass offline."""
    with _offline_guard():
        t01_counts = _run_browse_fixture_suite(T01_FIXTURE)
        st01_counts = _run_browse_fixture_suite(ST01_BROWSE_FIXTURE)

    assert t01_counts == {
        "routes": 8,
        "query_states": 11,
        "states": 8,
        "cards": 7,
        "dataset_cases": 3,
    }
    assert st01_counts == {
        "routes": 10,
        "query_states": 12,
        "states": 8,
        "cards": 7,
        "dataset_cases": 3,
    }


@pytest.mark.parametrize(
    "case", ST01_CASES["route_cases"], ids=[c["id"] for c in ST01_CASES["route_cases"]]
)
def test_st01_route_cases_and_opaque_handles(case: dict[str, Any]) -> None:
    """Verify opaque SHA-256 route handles and shared-plane enforcement."""
    with _offline_guard():
        path = case["path"]
        expected = case["expected"]
        subject_id = case.get("subject_id")
        if subject_id:
            if "{product_handle}" in path:
                handle = routes.product_handle(subject_id)
                path = path.replace("{product_handle}", handle)
                assert routes.PRODUCT_HANDLE_PATTERN.fullmatch(handle)
            if "{release_handle}" in path:
                handle = routes.release_handle(subject_id)
                path = path.replace("{release_handle}", handle)
                assert routes.RELEASE_HANDLE_PATTERN.fullmatch(handle)
            if "{package_handle}" in path:
                handle = routes.package_handle(subject_id)
                path = path.replace("{package_handle}", handle)
                assert routes.PACKAGE_HANDLE_PATTERN.fullmatch(handle)
            assert subject_id not in path

        match = routes.match_browse_route(path)
        if expected["match"] is False:
            assert match is None, case["id"]
            return

        assert match is not None, case["id"]
        assert match.route.name == expected["route"], case["id"]
        assert match.route.plane.value == expected["plane"], case["id"]
        assert (match.handle is not None) is expected["handle"], case["id"]
        assert routes.assert_shared_plane(match.route, None) is None


@pytest.mark.parametrize(
    "case", ST01_CASES["query_cases"], ids=[c["id"] for c in ST01_CASES["query_cases"]]
)
def test_st01_query_canonicalization(case: dict[str, Any]) -> None:
    """Verify public taxonomy query parsing and canonical encoding without cursors."""
    with _offline_guard():
        expected = case["expected"]
        parsed = routes.parse_browse_query(case["query"], route_name=case["route"])
        assert parsed == expected["parsed"], case["id"]
        canonical = routes.build_browse_query(**parsed)
        assert canonical == expected["canonical"], case["id"]
        assert "cursor" not in canonical


@pytest.mark.parametrize(
    "case", ST01_CASES["state_cases"], ids=[c["id"] for c in ST01_CASES["state_cases"]]
)
def test_st01_boundary_states_and_aria_semantics(case: dict[str, Any]) -> None:
    """Verify loading/slow/ready/empty/denied/error shell boundary states and ARIA attributes."""
    with _offline_guard():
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
    "case", ST01_CASES["card_cases"], ids=[c["id"] for c in ST01_CASES["card_cases"]]
)
def test_st01_card_cases_verify_package_invariants(case: dict[str, Any]) -> None:
    """Verify every ST01 card case obeys edition/release/ecosystem/license/count invariants."""
    with _offline_guard():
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
            unknown_dates = [
                rel["id"] for rel in card["releases"] if rel["release_date_status"] == "unknown"
            ]
            assert unknown_dates == expected["unknown_release_date_ids"]
            assert not ({e["id"] for e in card["editions"]} & {r["id"] for r in card["releases"]})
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

            mismatches = [pkg["id"] for pkg in card["packages"] if pkg["platform_ecosystem_mismatch"]]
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
            assert card["platform_ecosystem_mismatch"] is expected["platform_ecosystem_mismatch"]
            return

        resp = _serve(store, catalog_api.BASE_PATH + "/products", query=case["query"] or None)
        assert resp.http_status == 200, case["id"]
        view = model.build_software_list(resp.document)
        _assert_no_unit_or_count_leak(view, case["id"])

        assert view["state"] == expected["state"]
        assert view["collection"] == expected["collection"]
        assert view["unit_data"] == expected["unit_data"]
        assert view["counts"] == expected["counts"]
        assert len(view["cards"]) == expected["cards"]
        assert bool(view["pagination"]["next_cursor"]) is expected["next_cursor"]
        assert view["pagination"]["in_url"] is expected["pagination_in_url"]
        assert view["a11y"]["tab_order"] == [c["handle"] for c in view["cards"]]
        if "product_ids" in expected:
            assert [c["handle"] for c in view["cards"]] == [
                routes.product_handle(pid) for pid in expected["product_ids"]
            ]


def test_package_invariant_distinctions_and_explicit_unknowns() -> None:
    """Directly verify release/channel/ecosystem separation, unverified licenses, and zero install counts."""
    with _offline_guard():
        store = _store()

        # 1. Duplicate publisher names stay distinct by publisher_id and handle.
        dup = ST01_CASES["duplicate_publisher_case"]
        dup_cards = [
            model.build_product_card(_serve(store, _product_api_path(pid)).document)
            for pid in dup["product_ids"]
        ]
        assert {c["product"]["publisher_name"] for c in dup_cards} == {dup["shared_display_name"]}
        assert sorted(c["product"]["publisher_id"] for c in dup_cards) == sorted(dup["publisher_ids"])
        assert len({c["handle"] for c in dup_cards}) == 2

        # 2. Same raw version across two editions stays unmerged; editions != releases.
        alpha_card = model.build_product_card(
            _serve(store, _product_api_path("uad-sw-prod:synthetic-studio/alpha-suite")).document
        )
        same_ver = [r for r in alpha_card["releases"] if r["version_raw"] == "3.2.0"]
        assert len(same_ver) == 2
        assert len({r["edition_id"] for r in same_ver}) == 2
        assert alpha_card["channel_summary"]["same_version_in_multiple_editions"] is True

        # 3. Five distinct package ecosystems remain unmerged; platform filter annotates without dropping.
        rel_all = model.build_release_card(
            _serve(store, _release_api_path("uad-sw-rel:alpha-suite-community-3.2.0")).document
        )
        assert [(e["ecosystem"], e["package_type"], e["count"]) for e in rel_all["package_ecosystems"]] == [
            ("deb", "deb", 1),
            ("opaque", "generic", 1),
            ("pep440", "pypi", 1),
            ("rpm", "rpm", 1),
            ("semver", "npm", 1),
        ]
        rel_macos = model.build_release_card(
            _serve(store, _release_api_path("uad-sw-rel:alpha-suite-community-3.2.0")).document,
            platform="macos",
        )
        assert len(rel_macos["packages"]) == len(rel_all["packages"]) == 5
        assert rel_macos["platform_summary"] == {
            "requested": "macos",
            "compatible": 2,
            "incompatible": 3,
            "unknown": 0,
        }

        # 4. Unverified, NOASSERTION, conflicting, and missing licenses stay explicit.
        enterprise_rel = model.build_release_card(
            _serve(store, _release_api_path("uad-sw-rel:alpha-suite-enterprise-3.2.0")).document
        )
        assert enterprise_rel["license_claims"][0]["spdx_expression"] == "NOASSERTION"
        assert enterprise_rel["license_claims"][0]["flags"] == {
            "license_unknown": True,
            "license_incompatible": True,
            "redistribution_blocked": True,
        }

        delta_rel = model.build_release_card(
            _serve(store, _release_api_path("uad-sw-rel:delta-tool-0.9.0")).document
        )
        assert delta_rel["license_claims"] == []
        assert delta_rel["license_summary"]["state"] == "unknown"
        assert delta_rel["license_summary"]["unknown"] is True
        assert delta_rel["license_summary"]["incompatible"] is False
        assert delta_rel["license_summary"]["caveat"] == (
            "No license claim was recorded; the license is unknown."
        )

        # 5. Platform-ecosystem mismatch detected on deb/macos and rpm/windows, not deb/linux.
        beta_rel = model.build_release_card(
            _serve(store, _release_api_path("uad-sw-rel:beta-suite-standard-1.4.0")).document
        )
        mismatched = {pkg["purl"]["type"]: pkg["platform_ecosystem_mismatch"] for pkg in beta_rel["packages"]}
        assert mismatched == {"deb": True, "rpm": True, "pypi": False}

        # 6. No installation counts or unit data anywhere in rendered payloads.
        for payload in (alpha_card, rel_all, enterprise_rel, delta_rel, beta_rel):
            assert payload["counts"] == "catalog_only"
            assert payload["unit_data"] == "excluded"
            assert payload["collection"] == "software_catalog"
            _assert_no_unit_or_count_leak(payload, payload["card_kind"])


def test_wcag_22_aa_and_keyboard_contract() -> None:
    """Verify browse accessibility contract conforms to E15-01 shell WCAG 2.2 AA rules."""
    expected = ST01_CASES["keyboard_and_a11y"]
    contract = model.a11y_contract()
    assert contract["page_heading"] == expected["page_heading"]
    assert contract["product_heading_level"] == expected["product_heading_level"]
    assert contract["detail_heading_level"] == expected["detail_heading_level"]
    assert contract["skip_link"] == expected["skip_link"]
    assert [lm["role"] for lm in contract["landmarks"]] == expected["landmark_roles"]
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


# --- 3. Negative controls & additional ST02 fail-closed boundaries ----------


@pytest.mark.parametrize("control", ST01_CONTROLS, ids=[c["control_id"] for c in ST01_CONTROLS])
def test_st01_negative_controls_fail_closed(control: dict[str, Any]) -> None:
    """Execute all 5 ST01 negative control groups offline and verify fail-closed rejection."""
    cid = control["control_id"]
    with _offline_guard():
        if cid == "NC-SW-BROWSE-001-ROUTE-PRIVATE-VALUES-AND-CONTRACT":
            for entry in control["route_cases"]:
                if entry["expected_error"] == "private_value_in_url":
                    with pytest.raises(shell_security.ShellSecurityError) as exc_info:
                        routes.match_browse_route(entry["path"])
                    assert exc_info.value.code == "private_value_in_url", entry["case_id"]
                else:
                    with pytest.raises(routes.SoftwareBrowseContractError):
                        routes.match_browse_route(entry["path"])
            for bad_input in control["empty_handle_inputs"]:
                with pytest.raises(routes.SoftwareBrowseContractError):
                    routes.product_handle(bad_input)  # type: ignore[arg-type]
                with pytest.raises(routes.SoftwareBrowseContractError):
                    routes.release_handle(bad_input)  # type: ignore[arg-type]
                with pytest.raises(routes.SoftwareBrowseContractError):
                    routes.package_handle(bad_input)  # type: ignore[arg-type]

        elif cid == "NC-SW-BROWSE-002-SHARED-PLANE-AND-QUERY-REJECTIONS":
            tenant_id = control["tenant_id"]
            for route in routes.ROUTE_SPECS:
                with pytest.raises(shell_security.ShellSecurityError) as exc_info:
                    routes.assert_shared_plane(route, tenant_id)
                assert exc_info.value.code == "tenant_context_on_shared_catalog"
            for entry in control["query_cases"]:
                if entry["expected_error"] == "private_value_in_url":
                    with pytest.raises(shell_security.ShellSecurityError) as exc_info:
                        routes.parse_browse_query(entry["query"], route_name=entry["route"])
                    assert exc_info.value.code == "private_value_in_url", entry["case_id"]
                else:
                    with pytest.raises(routes.SoftwareBrowseContractError):
                        routes.parse_browse_query(entry["query"], route_name=entry["route"])
            for bad_build in control["invalid_build_queries"]:
                with pytest.raises(routes.SoftwareBrowseContractError):
                    routes.build_browse_query(
                        platform=bad_build["platform"], package_type=bad_build["package_type"]
                    )

        elif cid == "NC-SW-BROWSE-003-UNIT-DATA-COUNTS-AND-KEY-LEAKS":
            store = _store()
            targets = {
                "product_detail": (
                    _serve(store, _product_api_path("uad-sw-prod:synthetic-studio/alpha-suite")).document,
                    model.build_product_card,
                ),
                "release_detail": (
                    _serve(store, _release_api_path("uad-sw-rel:alpha-suite-community-3.2.0")).document,
                    model.build_release_card,
                ),
                "package_doc": (
                    _serve(store, _PACKAGES_API_PATH, query={"purl": "pkg:pypi/alpha-suite@3.2.0"}).document,
                    model.build_package_card,
                ),
                "product_list": (
                    _serve(store, catalog_api.BASE_PATH + "/products").document,
                    model.build_software_list,
                ),
            }
            for entry in control["catalog_leak_mutations"]:
                base_doc, builder = targets[entry["target"]]
                mutated = _set_nested(base_doc, entry["path"], entry["value"])
                with pytest.raises(catalog_api.CatalogLeakError):
                    builder(mutated)
            for entry in control["card_security_mutations"]:
                if entry["expected_exception"] == "CatalogLeakError":
                    with pytest.raises(catalog_api.CatalogLeakError) as leak_exc:
                        model.assert_card_safe(entry["payload"])
                    assert entry["expected_code"] in str(leak_exc.value), entry["case_id"]
                else:
                    with pytest.raises(shell_security.ShellSecurityError) as exc_info:
                        model.assert_card_safe(entry["payload"])
                    assert exc_info.value.code == entry["expected_code"], entry["case_id"]

        elif cid == "NC-SW-BROWSE-004-MODEL-LICENSE-AND-EVIDENCE-INTEGRITY":
            store = _store()
            targets = {
                "product_detail": (
                    _serve(store, _product_api_path("uad-sw-prod:synthetic-studio/alpha-suite")).document,
                    model.build_product_card,
                ),
                "release_detail": (
                    _serve(store, _release_api_path("uad-sw-rel:alpha-suite-community-3.2.0")).document,
                    model.build_release_card,
                ),
                "package_doc": (
                    _serve(store, _PACKAGES_API_PATH, query={"purl": "pkg:pypi/alpha-suite@3.2.0"}).document,
                    model.build_package_card,
                ),
            }
            for entry in control["model_rejections"]:
                base_doc, builder = targets[entry["target"]]
                mutated = _set_nested(base_doc, entry["path"], entry["value"])
                with pytest.raises(model.SoftwareBrowseModelError) as exc_info:
                    builder(mutated)
                assert entry["expected_substring"] in str(exc_info.value).lower(), entry["case_id"]
            leak_check = control["raw_server_error_leak_check"]
            state = model.software_browse_state(
                http_status=leak_check["http_status"],
                document=leak_check["document"],
            )
            serialized = json.dumps(state).lower()
            for token in leak_check["forbidden_tokens"]:
                assert token not in serialized

        elif cid == "NC-SW-BROWSE-005-DATASET-VALIDATION-AND-LOADER-GUARDS":
            base_catalog = ST01_CASES["catalog"]
            for entry in control["dataset_rejections"]:
                patched = catalog_api.CATALOG_MODEL.apply_patch(base_catalog, entry["patch"])
                with pytest.raises(catalog_api.CatalogAPIError) as exc_info:
                    catalog_api.SoftwareCatalogStore(patched)
                assert entry["expected_error"] in str(exc_info.value), entry["case_id"]
            with tempfile.TemporaryDirectory() as directory:
                tmp = Path(directory)
                for entry in control["loader_mutations"]:
                    payload = copy.deepcopy(ST01_BROWSE_FIXTURE)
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
        else:
            pytest.fail(f"Unexpected control_id: {cid!r}")


def test_additional_st02_fail_closed_boundaries() -> None:
    """Verify additional ST02 fail-closed guards across counts, HTTP states, and API plane."""
    with _offline_guard():
        # Remaining FORBIDDEN_COUNT_KEYS not covered in ST01 controls: host_count and install_count.
        with pytest.raises(shell_security.ShellSecurityError) as host_exc:
            model.assert_card_safe({"host_count": 2})
        assert host_exc.value.code == "installation_count_exposed"

        with pytest.raises(catalog_api.CatalogLeakError):
            model.assert_card_safe({"install_count": 5})

        # Canonical PURL string is allowed in assert_card_safe, while long hex / UUID is blocked.
        model.assert_card_safe({"purl": "pkg:pypi/alpha-suite@3.2.0"})
        with pytest.raises(shell_security.ShellSecurityError) as hex_exc:
            model.assert_card_safe({"note": "0123456789abcdef0123456789abcdef"})
        assert hex_exc.value.code == "private_value_in_card"

        # Non-GET and tenant-scoped requests are rejected at the E13-10 API plane boundary.
        store = _store()
        post_resp = _serve(store, catalog_api.BASE_PATH + "/products", method="POST")
        assert post_resp.http_status == 403
        assert post_resp.document["code"] == "UAD_AUTH_FORBIDDEN"
        tenant_resp = _serve(
            store,
            catalog_api.BASE_PATH + "/products",
            plane=request_context.Plane.PRIVATE_USER_DEVICE,
            tenant_id=TENANT_A,
        )
        assert tenant_resp.http_status == 403
        assert tenant_resp.document["code"] == "UAD_AUTH_TENANT_MISMATCH"

        # Boundary HTTP statuses 401, 402, 429 and retryability rules.
        state_401 = model.software_browse_state(http_status=401, document={"code": "UAD_AUTH_UNAUTHENTICATED"})
        assert state_401["status"] == "denied"
        assert state_401["retryable"] is False
        state_429 = model.software_browse_state(http_status=429, document={"code": "UAD_RATE_LIMITED"})
        assert state_429["status"] == "error"
        assert state_429["retryable"] is True

        # Long query value > MAX_QUERY_VALUE_LENGTH is rejected.
        with pytest.raises(routes.SoftwareBrowseContractError):
            routes.parse_browse_query("platform=" + ("x" * (routes.MAX_QUERY_VALUE_LENGTH + 1)))


# --- 4. Scoped verification report & explicit unexercised capabilities -------


def build_contract_verification_report() -> dict[str, Any]:
    """Run deterministic offline verification and assemble the scoped ST02 evidence report."""
    with _offline_guard():
        t01_counts = _run_browse_fixture_suite(T01_FIXTURE)
        st01_counts = _run_browse_fixture_suite(ST01_BROWSE_FIXTURE)
        store = _store()
        alpha_card = model.build_product_card(
            _serve(store, _product_api_path("uad-sw-prod:synthetic-studio/alpha-suite")).document
        )
        beta_card = model.build_product_card(
            _serve(store, _product_api_path("uad-sw-prod:synthetic-studio/beta-suite")).document
        )
        delta_rel = model.build_release_card(
            _serve(store, _release_api_path("uad-sw-rel:delta-tool-0.9.0")).document
        )
        beta_rel = model.build_release_card(
            _serve(store, _release_api_path("uad-sw-rel:beta-suite-standard-1.4.0")).document
        )
        a11y_issues = shell_a11y.validate_a11y_contract(
            {
                **model.a11y_contract(),
                "status_politeness": dict(shell_a11y.STATUS_POLITENESS),
                "focus_targets": dict(shell_a11y.FOCUS_TARGETS),
            }
        )

    assertions_summary = {
        "route_table_synced": _block(CONTRACT_DOC, "ROUTE TABLE") == routes.render_route_table(),
        "case_table_synced": _block(CONTRACT_DOC, "CASE TABLE") == model.render_case_table(T01_FIXTURE),
        "editions_and_releases_distinct": alpha_card["channel_summary"]["same_version_in_multiple_editions"] is True,
        "duplicate_publisher_names_separated": (
            alpha_card["product"]["publisher_name"] == beta_card["product"]["publisher_name"]
            and alpha_card["product"]["publisher_id"] != beta_card["product"]["publisher_id"]
        ),
        "missing_license_explicit_unknown": (
            delta_rel["license_summary"]["state"] == "unknown"
            and delta_rel["license_summary"]["unknown"] is True
        ),
        "platform_ecosystem_mismatch_flagged": any(
            pkg["platform_ecosystem_mismatch"] for pkg in beta_rel["packages"]
        ),
        "no_installation_counts_exposed": all(
            c["counts"] == "catalog_only" and c["unit_data"] == "excluded"
            for c in (alpha_card, beta_card, delta_rel, beta_rel)
        ),
        "wcag_22_aa_valid": a11y_issues == (),
    }

    return {
        "work_item": WORK_ITEM_ID,
        "issue": ISSUE_NUMBER,
        "parent_work_item": PARENT_WORK_ITEM_ID,
        "parent_issue": PARENT_ISSUE_NUMBER,
        "sibling_work_item": SIBLING_WORK_ITEM_ID,
        "sibling_issue": SIBLING_ISSUE_NUMBER,
        "command": (
            "PYTHONPATH=packages /tmp/uad-pytest-venv/bin/pytest -p no:cacheprovider -q "
            "tests/contracts/test_e15_wp07_st02_verify_software_catalog_browser.py "
            "tests/contracts/test_e15_wp07_st01_software_catalog_browser.py "
            "apps/dashboard/software/browse/test_dashboard_software_browse.py"
        ),
        "expected_exit_code": 0,
        "overall_disposition": "observed_pass" if all(assertions_summary.values()) else "unknown",
        "all_passed": all(assertions_summary.values()),
        "invariant": PACKAGE_INVARIANT,
        "offline_only": True,
        "live_network_used": False,
        "live_database_used": False,
        "live_browser_used": False,
        "operational_approval_granted": False,
        "passive_discovery_only": True,
        "disposition_vocabulary": list(DISPOSITION_STATES),
        "exercised": {
            "t01_fixture_cases": t01_counts,
            "st01_fixture_cases": st01_counts,
            "st01_route_cases": len(ST01_CASES["route_cases"]),
            "st01_query_cases": len(ST01_CASES["query_cases"]),
            "st01_state_cases": len(ST01_CASES["state_cases"]),
            "st01_card_cases": len(ST01_CASES["card_cases"]),
            "st01_negative_control_groups": len(ST01_CONTROLS),
            "additional_st02_fail_closed_checks": 7,
        },
        "assertions_summary": assertions_summary,
        "unexercised_capabilities": list(UNEXERCISED_CAPABILITIES),
    }


def test_scoped_verification_report_and_unexercised_capabilities() -> None:
    """Verify deterministic scoped report, disposition states, and explicit unexercised capabilities."""
    report = build_contract_verification_report()
    assert report["work_item"] == WORK_ITEM_ID
    assert report["issue"] == ISSUE_NUMBER
    assert report["parent_work_item"] == PARENT_WORK_ITEM_ID
    assert report["parent_issue"] == PARENT_ISSUE_NUMBER
    assert report["sibling_work_item"] == SIBLING_WORK_ITEM_ID
    assert report["sibling_issue"] == SIBLING_ISSUE_NUMBER
    assert report["expected_exit_code"] == 0
    assert report["overall_disposition"] == "observed_pass"
    assert report["all_passed"] is True
    assert report["invariant"] == PACKAGE_INVARIANT
    assert report["offline_only"] is True
    assert report["live_network_used"] is False
    assert report["live_database_used"] is False
    assert report["live_browser_used"] is False
    assert report["operational_approval_granted"] is False
    assert report["passive_discovery_only"] is True
    assert report["disposition_vocabulary"] == list(DISPOSITION_STATES)
    assert all(report["assertions_summary"].values())
    assert report["exercised"]["st01_negative_control_groups"] == 5

    unexercised = report["unexercised_capabilities"]
    assert len(unexercised) == len(UNEXERCISED_CAPABILITIES) == 5
    for item in unexercised:
        assert item["capability_id"].startswith("UNEXERCISED-")
        assert item["disposition"] in {"not_run", "not_supported", "unknown"}
        assert item["verified_offline"] is False
        assert item["area"]
        assert item["detail"]
        evidence_path = ROOT / item["evidence_ref"]
        assert evidence_path.is_file(), item["evidence_ref"]
        assert item["contract_keyword"] in evidence_path.read_text(encoding="utf-8"), (
            item["capability_id"]
        )
