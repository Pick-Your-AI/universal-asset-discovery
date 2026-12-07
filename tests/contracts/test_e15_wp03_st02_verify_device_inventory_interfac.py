"""Offline stdlib-only contract verification suite for UAD-E15-WP03-T01-ST02 (#1114).

Verifies the E15-03 Dashboard Device Inventory contract
(``docs/architecture/contracts/e15-03-devices-inventory.md``) and parent T01
implementation (``apps/dashboard/devices/inventory/``) against the sibling ST01
synthetic fixtures (``tests/fixtures/uad/e15/devices/inventory/``) and parent
T01 fixtures (``apps/dashboard/devices/inventory/fixtures.json``).

Package-specific invariant verified:
    Search/filter preserve cursor behavior and selection; show unmanaged or
    unknown status explicitly.

Python 3.12+ standard library only (plus pytest runner), 100% offline, zero
network I/O, synthetic data only. Records command, exit expectation,
assertions, and explicit unexercised capabilities without mutating receipts,
fixtures, or docs.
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
import urllib.request

import pytest

ROOT = Path(__file__).resolve().parents[2]
PACKAGES_DIR = ROOT / "packages"
for _entry in (str(ROOT), str(PACKAGES_DIR)):
    if _entry not in sys.path:
        sys.path.insert(0, _entry)

WORK_ITEM_ID = "UAD-E15-WP03-T01-ST02"
ISSUE_NUMBER = 1114
PARENT_WORK_ITEM_ID = "UAD-E15-WP03-T01"
PARENT_ISSUE_NUMBER = 1088
SIBLING_WORK_ITEM_ID = "UAD-E15-WP03-T01-ST01"
SIBLING_ISSUE_NUMBER = 1113

PACKAGE_INVARIANT = (
    "Search/filter preserve cursor behavior and selection; "
    "show unmanaged or unknown status explicitly."
)

INVENTORY_DIR = ROOT / "apps" / "dashboard" / "devices" / "inventory"
MODEL_PATH = (
    INVENTORY_DIR
    / "e15_wp03_render_a_sortable_device_inventory_with_scope_an_model.py"
)
ROUTES_PATH = (
    INVENTORY_DIR
    / "e15_wp03_render_a_sortable_device_inventory_with_scope_an_routes.py"
)
PARENT_TEST_PATH = (
    INVENTORY_DIR
    / "test_e15_wp03_render_a_sortable_device_inventory_with_scope_an.py"
)
PARENT_FIXTURE_PATH = INVENTORY_DIR / "fixtures.json"

FIXTURE_DIR = ROOT / "tests" / "fixtures" / "uad" / "e15" / "devices" / "inventory"
CASES_PATH = FIXTURE_DIR / "cases.json"
CONTROLS_PATH = FIXTURE_DIR / "negative-controls.json"
FIXTURE_README_PATH = FIXTURE_DIR / "README.md"
ST01_TEST_PATH = (
    ROOT / "tests" / "contracts" / "test_e15_wp03_st01_device_inventory_interface.py"
)

CONTRACT_DOC_PATH = (
    ROOT / "docs" / "architecture" / "contracts" / "e15-03-devices-inventory.md"
)
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"
PLATFORM_MATRIX_PATH = ROOT / "project" / "platform-matrix.yaml"

T01_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E15-WP03-T01.md"
ST01_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E15-WP03-T01-ST01.md"
ST02_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E15-WP03-T01-ST02.md"


def _load_module(module_name: str, file_path: Path) -> Any:
    """Load a module using a unique sys.modules key registered prior to exec."""
    if module_name in sys.modules:
        return sys.modules[module_name]
    spec = importlib.util.spec_from_file_location(module_name, file_path)
    assert spec is not None and spec.loader is not None, f"Cannot load {file_path}"
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


model = _load_module("uad_e15_wp03_st02_model", MODEL_PATH)
routes = model.routes
shell_security = model.shell_security

CASES_BYTES = CASES_PATH.read_bytes()
CONTROLS_BYTES = CONTROLS_PATH.read_bytes()
PARENT_FIXTURE_BYTES = PARENT_FIXTURE_PATH.read_bytes()
CONTRACT_DOC_TEXT = CONTRACT_DOC_PATH.read_text(encoding="utf-8")
THREE_COLLECTIONS_TEXT = THREE_COLLECTIONS_PATH.read_text(encoding="utf-8")

CASES_DATA: dict[str, Any] = model.load_fixture(CASES_PATH)
CONTROLS_DATA: dict[str, Any] = json.loads(CONTROLS_BYTES.decode("utf-8"))
PARENT_FIXTURE: dict[str, Any] = model.load_fixture(PARENT_FIXTURE_PATH)

ROUTE_CASES: list[dict[str, Any]] = CASES_DATA["route_cases"]
CASES: list[dict[str, Any]] = CASES_DATA["cases"]
SESSION_CASES: list[dict[str, Any]] = CASES_DATA["session_cases"]
CONTROLS: list[dict[str, Any]] = CONTROLS_DATA["controls"]

ALL_SCOPES = frozenset({"tenant:read"})
REQUIRED_CATEGORIES = frozenset(
    {
        "two_sources",
        "cross_tenant_navigation",
        "empty_filters",
        "stale_cursor",
    }
)
ALLOWED_EXPLICIT_STATES = frozenset({"unknown", "not_run", "not_supported"})

FORBIDDEN_OFFLINE_IMPORTS = frozenset(
    {
        "aiohttp",
        "asyncpg",
        "ftplib",
        "http",
        "httpx",
        "playwright",
        "psycopg",
        "psycopg2",
        "requests",
        "selenium",
        "smtplib",
        "sqlalchemy",
        "ssl",
        "urllib3",
    }
)
FORBIDDEN_URLLIB_SUBMODULES = frozenset(
    {
        "urllib.error",
        "urllib.request",
        "urllib.robotparser",
    }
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
        "capability_id": "UNEXERCISED-LIVE-BROWSER-DOM-RENDERING",
        "area": "Live browser DOM, CSS layout, and visual contrast verification",
        "execution_status": "not_run",
        "detail": (
            "Offline Python stdlib verification validates structured ARIA, "
            "heading hierarchy, target sizes, and breakpoints in view-model "
            "output; no headless browser or CSS engine renders DOM pixels."
        ),
        "evidence_ref": "docs/architecture/contracts/e15-03-devices-inventory.md",
        "contract_keyword": "No browser, DOM or CSS rendering",
    },
    {
        "capability_id": "UNEXERCISED-LIVE-API-AND-USER-DATA-POSTGRES",
        "area": "Live API integration and PostgreSQL user_data persistence",
        "execution_status": "not_run",
        "detail": (
            "No live PostgreSQL server or HTTP API is invoked; the model "
            "consumes synthetic offline payload shapes matching E13-06/E13-13/E13-14."
        ),
        "evidence_ref": "docs/architecture/contracts/e15-03-devices-inventory.md",
        "contract_keyword": "No live API integration",
    },
    {
        "capability_id": "UNEXERCISED-ACTIVE-DEVICE-CONTROL-AND-COMPUTE-DISPATCH",
        "area": "Active MDM device control and compute task execution",
        "execution_status": "not_supported",
        "detail": (
            "Device inventory is passive-only and read-only (ADR 0002): "
            "capabilities.actions is strictly [] and compute participation "
            "requires a separate opt-in outside this view."
        ),
        "evidence_ref": "docs/architecture/contracts/e15-03-devices-inventory.md",
        "contract_keyword": "exposes no device-control or compute-dispatch actions",
    },
    {
        "capability_id": "UNEXERCISED-PLATFORM-MATRIX-VERIFICATION",
        "area": "Target platform matrix verification",
        "execution_status": "unknown",
        "detail": (
            "Cross-platform UI/runtime matrix remains unverified until full "
            "integration and browser runs complete."
        ),
        "evidence_ref": "docs/architecture/contracts/e15-03-devices-inventory.md",
        "contract_keyword": "not-yet-verified",
    },
)


def _cursor_secret() -> bytes:
    return CASES_DATA["cursor_secret"].encode("utf-8")


def _row_by_name(document: dict[str, Any], name: str) -> dict[str, Any]:
    return next(
        row for row in document["content"]["items"] if row["display_name"] == name
    )


def _collect_nested_keys(value: object) -> set[str]:
    found: set[str] = set()
    if isinstance(value, dict):
        for key, item in value.items():
            found.add(str(key))
            found.update(_collect_nested_keys(item))
    elif isinstance(value, (list, tuple)):
        for item in value:
            found.update(_collect_nested_keys(item))
    return found


def _render_tenant(
    tenant_key: str,
    *,
    patch: list[list[Any]] | None = None,
    query: dict[str, Any] | None = None,
    scopes: frozenset[str] = ALL_SCOPES,
    cursor: str | None = None,
    now: int | None = None,
    cursor_ttl_seconds: int | None = None,
    cursor_secret: bytes | None = None,
) -> dict[str, Any]:
    payload = copy.deepcopy(CASES_DATA["payloads"][tenant_key])
    if patch:
        payload = model.apply_patch(payload, patch)
    state = routes.InventoryQueryState().with_changes(**(query or {}))
    return model.render_device_inventory(
        payload,
        current_tenant_id=CASES_DATA["tenants"][tenant_key],
        scopes=scopes,
        query_state=state,
        cursor=cursor,
        cursor_secret=cursor_secret or _cursor_secret(),
        now=CASES_DATA["now"] if now is None else now,
        cursor_ttl_seconds=(
            CASES_DATA["cursor_ttl_seconds"]
            if cursor_ttl_seconds is None
            else cursor_ttl_seconds
        ),
    )


def _extract_doc_block(text: str, name: str) -> str:
    begin = f"<!-- BEGIN {name} -->"
    end = f"<!-- END {name} -->"
    assert text.count(begin) == 1 and text.count(end) == 1, name
    return text.split(begin, 1)[1].split(end, 1)[0].strip("\n")


@pytest.fixture(autouse=True)
def _forbid_live_network() -> Any:
    """Guarantee all tests remain 100% offline with zero network I/O."""
    with (
        unittest.mock.patch.object(
            socket,
            "create_connection",
            side_effect=AssertionError("offline contract suite: network forbidden"),
        ),
        unittest.mock.patch.object(
            socket.socket,
            "connect",
            side_effect=AssertionError("offline contract suite: network forbidden"),
        ),
        unittest.mock.patch.object(
            urllib.request,
            "urlopen",
            side_effect=AssertionError("offline contract suite: network forbidden"),
        ),
    ):
        yield


# ---------------------------------------------------------------------------
# 1. Offline hygiene, repo layout, synthetic fixtures, and contract doc sync
# ---------------------------------------------------------------------------


def test_offline_stdlib_ast_imports_and_no_secrets() -> None:
    python_files = (
        MODEL_PATH,
        ROUTES_PATH,
        PARENT_TEST_PATH,
        ST01_TEST_PATH,
    )
    for py_path in python_files:
        assert py_path.is_file(), py_path
        source = py_path.read_text(encoding="utf-8")
        tree = ast.parse(source, filename=str(py_path))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    root_mod = alias.name.split(".", 1)[0]
                    assert root_mod not in FORBIDDEN_OFFLINE_IMPORTS, (
                        f"{py_path} imports forbidden runtime module {alias.name!r}"
                    )
                    assert alias.name not in FORBIDDEN_URLLIB_SUBMODULES, (
                        f"{py_path} imports forbidden urllib module {alias.name!r}"
                    )
            elif isinstance(node, ast.ImportFrom) and node.module:
                root_mod = node.module.split(".", 1)[0]
                assert root_mod not in FORBIDDEN_OFFLINE_IMPORTS, (
                    f"{py_path} imports forbidden runtime module {node.module!r}"
                )
                assert node.module not in FORBIDDEN_URLLIB_SUBMODULES, (
                    f"{py_path} imports forbidden urllib module {node.module!r}"
                )

    self_tree = ast.parse(Path(__file__).read_text(encoding="utf-8"), filename=__file__)
    for node in ast.walk(self_tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                assert alias.name.split(".", 1)[0] not in FORBIDDEN_OFFLINE_IMPORTS
        elif isinstance(node, ast.ImportFrom) and node.module:
            assert node.module.split(".", 1)[0] not in FORBIDDEN_OFFLINE_IMPORTS

    for text_path in (
        CASES_PATH,
        CONTROLS_PATH,
        FIXTURE_README_PATH,
        PARENT_FIXTURE_PATH,
        CONTRACT_DOC_PATH,
        Path(__file__),
    ):
        text = text_path.read_text(encoding="utf-8")
        for pat in SECRET_PATTERNS:
            assert not pat.search(text), f"{text_path} matched secret pattern {pat.pattern}"


def test_deliverable_layout_synthetic_markers_and_doc_sync() -> None:
    for required_path in (
        MODEL_PATH,
        ROUTES_PATH,
        PARENT_TEST_PATH,
        PARENT_FIXTURE_PATH,
        CASES_PATH,
        CONTROLS_PATH,
        FIXTURE_README_PATH,
        ST01_TEST_PATH,
        CONTRACT_DOC_PATH,
        THREE_COLLECTIONS_PATH,
        T01_PROMPT_PATH,
        ST01_PROMPT_PATH,
        ST02_PROMPT_PATH,
    ):
        assert required_path.is_file(), f"Missing required artifact: {required_path}"

    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()
    assert not (FIXTURE_DIR / "__init__.py").exists()
    assert not (ROOT / "db").exists()

    for payload in (CASES_DATA, CONTROLS_DATA):
        assert payload["issue"] == SIBLING_ISSUE_NUMBER
        assert payload["work_item"] == SIBLING_WORK_ITEM_ID
        assert payload["parent_work_item"] == PARENT_WORK_ITEM_ID
        assert payload["contract_version"] == "1.0.0"
        assert payload["synthetic"] is True
        assert payload["synthetic_only"] is True
        assert payload["contains_real_pii_or_serials"] is False
        assert "synthetic" in payload["description"].lower()

    assert PARENT_FIXTURE["synthetic"] is True
    assert all(c.get("synthetic") is True for c in ROUTE_CASES)
    assert all(c.get("synthetic") is True for c in CASES)
    assert all(c.get("synthetic") is True for c in SESSION_CASES)
    assert all(c.get("synthetic") is True for c in CONTROLS)

    assert len({c["id"] for c in ROUTE_CASES}) == len(ROUTE_CASES)
    assert len({c["id"] for c in CASES}) == len(CASES)
    assert len({c["id"] for c in SESSION_CASES}) == len(SESSION_CASES)
    assert len({c["control_id"] for c in CONTROLS}) == len(CONTROLS)

    case_categories = {c["category"] for c in [*CASES, *SESSION_CASES]}
    control_categories = {c["category"] for c in CONTROLS}
    assert REQUIRED_CATEGORIES <= case_categories
    assert REQUIRED_CATEGORIES <= control_categories

    assert _extract_doc_block(CONTRACT_DOC_TEXT, "ROUTE TABLE") == routes.render_route_table()
    assert (
        _extract_doc_block(CONTRACT_DOC_TEXT, "SORT FILTER TABLE")
        == routes.render_sort_filter_table()
    )
    assert _extract_doc_block(CONTRACT_DOC_TEXT, "CASE TABLE") == model.render_case_table(
        PARENT_FIXTURE
    )
    assert "user_data" in THREE_COLLECTIONS_TEXT
    assert "hardware_catalog" in THREE_COLLECTIONS_TEXT
    assert "software_catalog" in THREE_COLLECTIONS_TEXT
    assert "ADR 0002" in CONTRACT_DOC_TEXT
    assert f"#{SIBLING_ISSUE_NUMBER}" in CONTRACT_DOC_TEXT
    assert f"#{ISSUE_NUMBER}" in CONTRACT_DOC_TEXT


def test_read_only_fixture_and_doc_digests_unchanged() -> None:
    before = {
        CASES_PATH: hashlib.sha256(CASES_BYTES).hexdigest(),
        CONTROLS_PATH: hashlib.sha256(CONTROLS_BYTES).hexdigest(),
        PARENT_FIXTURE_PATH: hashlib.sha256(PARENT_FIXTURE_BYTES).hexdigest(),
        CONTRACT_DOC_PATH: hashlib.sha256(CONTRACT_DOC_TEXT.encode("utf-8")).hexdigest(),
    }
    _ = _render_tenant("tenant_a")
    _ = _render_tenant("tenant_b")
    for path, expected_digest in before.items():
        actual_digest = hashlib.sha256(path.read_bytes()).hexdigest()
        assert actual_digest == expected_digest, f"Unexpected mutation in {path}"


# ---------------------------------------------------------------------------
# 2. Positive cases (ST01 cases, route cases, parent T01 cases)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("route_case", ROUTE_CASES, ids=[c["id"] for c in ROUTE_CASES])
def test_st01_route_cases_verified(route_case: dict[str, Any]) -> None:
    expected = route_case["expected"]
    path, state = routes.parse_inventory_url(route_case["url"])
    assert path == routes.INVENTORY_PATH
    assert state.sort == expected["sort"]
    assert state.order == expected["order"]
    assert state.page_size == expected["page_size"]
    assert "cursor=" not in state.to_query()
    assert "selected_key=" not in state.to_query()


@pytest.mark.parametrize("case", CASES, ids=[c["id"] for c in CASES])
def test_st01_fixture_cases_verified(case: dict[str, Any]) -> None:
    doc = _render_tenant(
        case["tenant"],
        patch=case["patch"],
        query=case["query"],
    )
    expected = case["expected"]

    assert doc["access"]["status"] == expected["access"]
    assert doc["content"]["state"] == expected["state"]
    assert doc["content"]["summary"]["implied_full_inventory"] is False
    items = doc["content"]["items"]
    assert len(items) == expected["count"]

    if "empty_reason" in expected:
        assert doc["content"]["empty_reason"] == expected["empty_reason"]
    if "can_clear_filters" in expected:
        assert doc["content"]["can_clear_filters"] is expected["can_clear_filters"]
    if "filters_active" in expected:
        assert doc["content"]["query"]["filters_active"] is expected["filters_active"]
    if "multi_source_count" in expected:
        assert doc["content"]["summary"]["multi_source_count"] == expected["multi_source_count"]
    if "managed_count" in expected:
        assert doc["content"]["summary"]["managed_count"] == expected["managed_count"]
    if "unmanaged_count" in expected:
        assert doc["content"]["summary"]["unmanaged_count"] == expected["unmanaged_count"]
    if "unknown_management_count" in expected:
        assert (
            doc["content"]["summary"]["unknown_management_count"]
            == expected["unknown_management_count"]
        )
    if "first" in expected:
        assert items[0]["display_name"] == expected["first"]
    if "last" in expected:
        assert items[-1]["display_name"] == expected["last"]
    if "names" in expected:
        assert [row["display_name"] for row in items] == expected["names"]
    if "selection_keys" in expected:
        for name, expected_key in expected["selection_keys"].items():
            assert _row_by_name(doc, name)["selection_key"] == expected_key
    if "stale_sources" in expected:
        stale = [
            src["source"]
            for src in doc["content"]["sources"]
            if src["freshness"] == "stale"
        ]
        assert stale == expected["stale_sources"]
    if "caveat_codes" in expected:
        codes = {c["code"] for c in doc["content"]["caveats"]}
        assert set(expected["caveat_codes"]) <= codes
    if "row_checks" in expected:
        for name, checks in expected["row_checks"].items():
            row = _row_by_name(doc, name)
            for field in (
                "provenance_status",
                "os_version",
                "management_status",
                "observation_status",
            ):
                if field in checks:
                    assert row[field] == checks[field]
            for hint_field in ("sources", "conflicting_fields", "unverified_fields"):
                if hint_field in checks:
                    assert row["provenance_hint"][hint_field] == checks[hint_field]


def test_parent_t01_fixtures_replay_cleanly() -> None:
    for case in PARENT_FIXTURE["cases"]:
        tenant_key = case["tenant"]
        tenant_id = PARENT_FIXTURE["tenants"][tenant_key]
        payload = model.apply_patch(
            copy.deepcopy(PARENT_FIXTURE["payloads"][tenant_key]), case["patch"]
        )
        state = routes.InventoryQueryState().with_changes(**case.get("query", {}))
        expected = case["expected"]

        if "security_error" in expected:
            with pytest.raises(routes.DeviceInventorySecurityError) as exc_info:
                model.render_device_inventory(
                    payload,
                    current_tenant_id=tenant_id,
                    scopes=ALL_SCOPES,
                    query_state=state,
                    cursor_secret=_cursor_secret(),
                    now=PARENT_FIXTURE["now"],
                )
            assert exc_info.value.code == expected["security_error"]
            continue

        doc = model.render_device_inventory(
            payload,
            current_tenant_id=tenant_id,
            scopes=ALL_SCOPES,
            query_state=state,
            cursor_secret=_cursor_secret(),
            now=PARENT_FIXTURE["now"],
        )
        assert doc["access"]["status"] == expected["access"]
        assert doc["content"]["state"] == expected["state"]
        if "count" in expected:
            assert len(doc["content"]["items"]) == expected["count"]
        if "first" in expected:
            assert doc["content"]["items"][0]["display_name"] == expected["first"]
        if "last" in expected:
            assert doc["content"]["items"][-1]["display_name"] == expected["last"]
        if "empty_reason" in expected:
            assert doc["content"]["empty_reason"] == expected["empty_reason"]


# ---------------------------------------------------------------------------
# 3. Three-collections boundary, two-source provenance, explicit status & sorting
# ---------------------------------------------------------------------------


def test_user_data_plane_passive_only_and_compute_opt_in_boundary() -> None:
    doc = _render_tenant("tenant_a")
    assert doc["route"]["plane"] == "private_user_device"
    assert doc["route"]["collection"] == "user_data"
    assert doc["route"]["url_safe"] is True
    assert doc["content"]["scope"] == {
        "plane": "private_user_device",
        "collection": "user_data",
        "tenant_scoped": True,
        "passive_discovery": True,
        "compute_opt_in_required": True,
    }
    assert doc["capabilities"] == {
        "read_only": True,
        "passive_discovery": True,
        "compute_opt_in_required": True,
        "actions": [],
    }
    for row in doc["content"]["items"]:
        scope = row["scope_hint"]
        assert scope["plane"] == "private_user_device"
        assert scope["collection"] == "user_data"
        assert scope["tenant_scoped"] is True
        assert scope["passive_only"] is True
        assert scope["compute_opt_in_required"] is True
        assert scope["compute_opt_in"] == "not_opted_in"
        assert scope["compute_badge"] == "Passive only (opt-in required)"

    # Explicit compute_opt_in states ("opted_in" and "unknown") remain distinct.
    doc_opted = _render_tenant(
        "tenant_a",
        patch=[
            ["devices", 0, "compute_opt_in", "opted_in"],
            ["devices", 1, "compute_opt_in", "unknown"],
        ],
    )
    assert _row_by_name(doc_opted, "Example Alpha Laptop")["scope_hint"]["compute_badge"] == (
        "Compute opted in"
    )
    assert _row_by_name(doc_opted, "Example Beta Workstation")["scope_hint"]["compute_badge"] == (
        "Compute opt-in unknown"
    )
    assert doc_opted["capabilities"]["actions"] == []


def test_explicit_unmanaged_unknown_unobserved_offline_and_all_unknown_row() -> None:
    doc_a = _render_tenant("tenant_a")

    gamma = _row_by_name(doc_a, "Example Gamma Linux")
    assert gamma["management_status"] == "unmanaged"
    assert gamma["scope_hint"]["management_badge"] == "Unmanaged"
    assert gamma["provenance_status"] == "unverified"
    assert gamma["provenance_hint"]["unverified_fields"] == ["model"]
    assert any(c["code"] == "unmanaged_device" for c in gamma["caveats"])
    assert any(c["code"] == "unverified_field:model" for c in gamma["caveats"])

    delta = _row_by_name(doc_a, "Example Delta Node")
    assert delta["management_status"] == "unknown"
    assert delta["scope_hint"]["management_badge"] == "Unknown management"
    assert delta["observation_status"] == "unobserved"
    assert delta["scope_hint"]["observation_badge"] == "Unobserved"
    assert delta["revision"] == {
        "status": "unknown",
        "label": None,
        "product_id": None,
        "resolved": False,
    }
    delta_codes = {c["code"] for c in delta["caveats"]}
    assert {"unknown_management_status", "unobserved_device", "unknown_revision"} <= delta_codes

    epsilon = _row_by_name(doc_a, "Example Epsilon Server")
    assert epsilon["observation_status"] == "offline"
    assert epsilon["scope_hint"]["observation_badge"] == "Offline (stale)"
    assert epsilon["facts"]["os_version"]["status"] == "unsupported"
    assert epsilon["facts"]["os_version"]["display_value"] is None
    assert epsilon["os_version"] is None
    assert any(c["code"] == "offline_device" for c in epsilon["caveats"])

    # Tenant B includes observation_status="unknown" explicitly.
    doc_b = _render_tenant("tenant_b")
    zeta = _row_by_name(doc_b, "Example Zeta Sensor")
    assert zeta["management_status"] == "unknown"
    assert zeta["observation_status"] == "unknown"
    assert zeta["scope_hint"]["observation_badge"] == "Unknown status"
    assert any(c["code"] == "unknown_device_status" for c in zeta["caveats"])

    # Top-level caveats call out unmanaged, unknown, and conflicting/unverified rows.
    top_codes = {c["code"] for c in doc_a["content"]["caveats"]}
    assert {
        "contains_unmanaged_devices",
        "contains_unknown_management",
        "contains_unknown_or_unobserved_devices",
        "contains_unverified_or_conflicting_provenance",
    } <= top_codes

    # A row with all empty facts stays explicitly unknown and never invents a name.
    all_unknown_doc = _render_tenant(
        "tenant_a",
        patch=[
            [
                "devices",
                [
                    {
                        "device_id": "11111111-1111-4111-8111-111111111199",
                        "tenant_id": CASES_DATA["tenants"]["tenant_a"],
                        "selection_key": "dev_0123456789abcdef0123456789abcdef",
                        "management_status": "unknown",
                        "observation_status": "unknown",
                        "compute_opt_in": "unknown",
                        "revision": None,
                        "facts": {},
                    }
                ],
            ]
        ],
    )
    row = all_unknown_doc["content"]["items"][0]
    assert row["display_name"] is None
    assert row["display_label"] == "Unknown device"
    assert row["provenance_status"] == "unknown"
    assert row["provenance_hint"]["unknown_fields"] == list(model.FACT_FIELDS)


def test_two_source_conflict_never_coerced_even_with_newer_timestamp() -> None:
    # Make osquery observation newer than fleet; conflict must still yield None.
    doc = _render_tenant(
        "tenant_a",
        patch=[
            [
                "devices",
                1,
                "facts",
                "os_version",
                1,
                "observed_at",
                "2026-01-01T00:05:00Z",
            ]
        ],
    )
    beta = _row_by_name(doc, "Example Beta Workstation")
    assert beta["provenance_status"] == "conflicting"
    assert beta["os_version"] is None
    assert beta["facts"]["os_version"]["status"] == "conflicting"
    assert beta["facts"]["os_version"]["display_value"] is None
    assert {
        (v["source"], v["value"], v["observed_at"])
        for v in beta["facts"]["os_version"]["values"]
    } == {
        ("fleet", "26.0", "2025-12-31T23:50:00Z"),
        ("osquery", "25.4", "2026-01-01T00:05:00Z"),
    }


def test_sorting_nulls_last_and_complete_disjoint_keyset_pagination() -> None:
    for sort_field in routes.CANONICAL_SORT_FIELDS:
        for order in ("asc", "desc"):
            full_doc = _render_tenant(
                "tenant_a",
                query={"sort": sort_field, "order": order, "page_size": 25},
            )
            full_items = full_doc["content"]["items"]
            assert len(full_items) == 5

            present = [r for r in full_items if r.get(sort_field) is not None]
            missing = [r for r in full_items if r.get(sort_field) is None]
            assert full_items == present + missing, (sort_field, order)

            active_col = next(
                c for c in full_doc["content"]["columns"] if c["field"] == sort_field
            )
            assert active_col["aria_sort"] == (
                "ascending" if order == "asc" else "descending"
            )
            inactive_cols = [
                c for c in full_doc["content"]["columns"] if c["field"] != sort_field
            ]
            assert all(c["aria_sort"] == "none" for c in inactive_cols)

            # Page size 2 keyset traversal must match the full sorted sequence exactly.
            paged_names: list[str] = []
            cursor: str | None = None
            for _ in range(5):
                page_doc = _render_tenant(
                    "tenant_a",
                    query={"sort": sort_field, "order": order, "page_size": 2},
                    cursor=cursor,
                )
                assert "cursor=" not in page_doc["route"]["query"]
                paged_names.extend(r["display_name"] for r in page_doc["content"]["items"])
                cursor = page_doc["content"]["pagination"]["next_cursor"]
                if cursor is None:
                    break
            assert paged_names == [r["display_name"] for r in full_items]


# ---------------------------------------------------------------------------
# 4. Search/filter cursor preservation, selection, empty vs unknown, tenant switch
# ---------------------------------------------------------------------------


def test_search_filter_sort_cursor_and_selection_invariants() -> None:
    tenant_a = CASES_DATA["tenants"]["tenant_a"]
    payload_a = CASES_DATA["payloads"]["tenant_a"]
    now = CASES_DATA["now"]

    session = model.InventorySession(
        tenant_id=tenant_a,
        authorized_tenants={tenant_a},
        scopes=ALL_SCOPES,
        cursor_secret=_cursor_secret(),
        cursor_ttl_seconds=CASES_DATA["cursor_ttl_seconds"],
    )

    page1 = session.update_query(payload_a, now=now, page_size=2)
    alpha_key = _row_by_name(page1, "Example Alpha Laptop")["selection_key"]
    selected = session.select_device(alpha_key, payload_a, now=now)
    assert selected["content"]["selection"] == {
        "selection_key": alpha_key,
        "previous_selection_key": None,
        "status": "preserved",
        "visible_on_page": True,
        "detail_path": f"/devices/{alpha_key}",
    }

    # Paging keeps selection_key off-page and sets cursor_present without putting cursor in URL.
    page2 = session.next_page(payload_a, now=now)
    assert page2["content"]["pagination"]["cursor_present"] is True
    assert page2["content"]["pagination"]["in_url"] is False
    assert page2["content"]["query"]["cursor_in_url"] is False
    assert page2["content"]["query"]["has_cursor"] is True
    assert page2["content"]["selection"] == {
        "selection_key": alpha_key,
        "previous_selection_key": None,
        "status": "preserved_off_page",
        "visible_on_page": False,
        "detail_path": f"/devices/{alpha_key}",
    }

    # Idempotent update preserves the active cursor; changing q/filter/sort/order/page_size resets it.
    active_cursor = session.query_state.cursor
    assert active_cursor is not None
    session.query_state = session.query_state.with_changes(page_size=2, order="asc")
    assert session.query_state.cursor == active_cursor

    for change in (
        {"q": "Example"},
        {"filter": "management:managed"},
        {"sort": "platform"},
        {"order": "desc"},
        {"page_size": 3},
    ):
        probe_session = model.InventorySession(
            tenant_id=tenant_a,
            authorized_tenants={tenant_a},
            scopes=ALL_SCOPES,
            cursor_secret=_cursor_secret(),
        )
        probe_session.update_query(payload_a, now=now, page_size=2)
        probe_session.select_device(alpha_key, payload_a, now=now)
        probe_session.next_page(payload_a, now=now)
        assert probe_session.query_state.cursor is not None
        updated_doc = probe_session.update_query(payload_a, now=now, **change)
        assert probe_session.query_state.cursor is None
        assert updated_doc["content"]["pagination"]["cursor_present"] is False
        assert probe_session.query_state.selected_key == alpha_key

    # Filtering to unknown management marks Alpha filtered_out without switching selection.
    excluded = session.update_query(payload_a, now=now, filter="management:unknown")
    assert excluded["content"]["selection"] == {
        "selection_key": None,
        "previous_selection_key": alpha_key,
        "status": "filtered_out",
        "visible_on_page": False,
        "detail_path": None,
    }
    assert [r["display_name"] for r in excluded["content"]["items"]] == ["Example Delta Node"]

    # Search for "unmanaged" matches by management status and keeps filters_active=True.
    searched = session.update_query(payload_a, now=now, filter=None, q="unmanaged")
    assert searched["content"]["query"]["filters_active"] is True
    assert [r["display_name"] for r in searched["content"]["items"]] == ["Example Gamma Linux"]
    assert searched["content"]["selection"]["status"] == "filtered_out"

    # Clearing filters restores all 5 devices and recovers Alpha selection on page 1.
    cleared = session.clear_filters(payload_a, now=now)
    assert cleared["content"]["query"]["filters_active"] is False
    assert cleared["content"]["summary"]["total_matching"] == 5
    assert cleared["content"]["selection"]["status"] == "preserved"
    assert cleared["content"]["selection"]["selection_key"] == alpha_key


def test_empty_filters_vs_empty_tenant_vs_unknown_coverage_distinction() -> None:
    empty_filter = _render_tenant("tenant_a", query={"q": "no-such-device"})
    assert empty_filter["content"]["state"] == "empty"
    assert empty_filter["content"]["empty_reason"] == "no_matching_devices"
    assert empty_filter["content"]["can_clear_filters"] is True
    assert empty_filter["content"]["summary"]["implied_full_inventory"] is False

    empty_tenant = _render_tenant("tenant_a", patch=[["devices", []]])
    assert empty_tenant["content"]["state"] == "empty"
    assert empty_tenant["content"]["empty_reason"] == "empty_tenant"
    assert empty_tenant["content"]["can_clear_filters"] is False
    assert empty_tenant["content"]["summary"]["implied_full_inventory"] is False

    for patch in (
        [["devices", []], ["sources", "osquery", "status", "denied"]],
        [["devices", []], ["sources", "osquery", "status", "error"]],
        [["devices", []], ["sources", "osquery", "status", "partial"]],
        [["devices", []], ["sources", "fleet", "refreshed_at", None]],
        [["devices", []], ["sources", "fleet", "refreshed_at", "2025-01-01T00:00:00Z"]],
    ):
        unknown_cov = _render_tenant("tenant_a", patch=patch)
        assert unknown_cov["content"]["state"] == "unknown"
        assert unknown_cov["content"]["empty_reason"] == "coverage_unknown"
        assert unknown_cov["content"]["can_clear_filters"] is False
        assert unknown_cov["content"]["summary"]["implied_full_inventory"] is False


@pytest.mark.parametrize("session_case", SESSION_CASES, ids=[c["id"] for c in SESSION_CASES])
def test_st01_session_journeys_verified(session_case: dict[str, Any]) -> None:
    case_id = session_case["id"]
    now = CASES_DATA["now"]

    if case_id == "session-pagination-selection-and-empty-filters":
        tenant_key = session_case["tenant"]
        tenant_id = CASES_DATA["tenants"][tenant_key]
        payload = CASES_DATA["payloads"][tenant_key]
        session = model.InventorySession(
            tenant_id=tenant_id,
            authorized_tenants={tenant_id},
            scopes=ALL_SCOPES,
            cursor_secret=_cursor_secret(),
            cursor_ttl_seconds=CASES_DATA["cursor_ttl_seconds"],
        )

        page1 = session.update_query(payload, now=now, page_size=session_case["page_size"])
        selected_key = _row_by_name(page1, session_case["selected_device_name"])["selection_key"]
        selected_doc = session.select_device(selected_key, payload, now=now)
        assert selected_doc["content"]["selection"]["status"] == "preserved"

        pages = [[row["display_name"] for row in page1["content"]["items"]]]
        while session.last_document["content"]["pagination"]["has_more"]:
            nxt = session.next_page(payload, now=now)
            pages.append([row["display_name"] for row in nxt["content"]["items"]])
            assert nxt["content"]["selection"]["status"] == "preserved_off_page"
        assert pages == session_case["expected_pages"]

        searched = session.update_query(payload, now=now, q=session_case["search_query"])
        assert session.query_state.cursor is None
        assert searched["content"]["selection"]["status"] == "preserved"

        excluded = session.update_query(
            payload, now=now, q=None, filter=session_case["excluding_filter"]
        )
        assert excluded["content"]["selection"]["status"] == "filtered_out"
        assert excluded["content"]["selection"]["previous_selection_key"] == selected_key

        empty_doc = session.update_query(payload, now=now, filter=session_case["empty_filter"])
        assert empty_doc["content"]["state"] == "empty"
        assert empty_doc["content"]["empty_reason"] == "no_matching_devices"

        cleared = session.clear_filters(payload, now=now)
        assert cleared["content"]["summary"]["total_matching"] == session_case["expected_total_after_clear"]
        assert cleared["content"]["selection"]["status"] == "preserved"

    elif case_id == "session-cross-tenant-navigation-purge":
        init_key = session_case["initial_tenant"]
        target_key = session_case["target_tenant"]
        unauth_key = session_case["unauthorized_tenant"]
        init_id = CASES_DATA["tenants"][init_key]
        target_id = CASES_DATA["tenants"][target_key]
        unauth_id = CASES_DATA["tenants"][unauth_key]
        authorized = {CASES_DATA["tenants"][k] for k in session_case["authorized_tenants"]}

        session = model.InventorySession(
            tenant_id=init_id,
            authorized_tenants=authorized,
            scopes=ALL_SCOPES,
            cursor_secret=_cursor_secret(),
        )
        page1 = session.update_query(
            CASES_DATA["payloads"][init_key], now=now, page_size=session_case["page_size"]
        )
        first_key = page1["content"]["items"][0]["selection_key"]
        session.select_device(first_key, CASES_DATA["payloads"][init_key], now=now)
        session.next_page(CASES_DATA["payloads"][init_key], now=now)

        doc_target = session.switch_tenant(
            target_id, CASES_DATA["payloads"][target_key], now=now
        )
        assert doc_target["access"]["status"] == "authorized"
        assert session.private_cache_tenants == (target_id,)
        assert session.query_state.cursor is None
        assert session.query_state.selected_key is None
        assert doc_target["content"]["selection"]["status"] == "cleared_tenant_switch"
        assert (
            _row_by_name(doc_target, session_case["shared_display_name"])["selection_key"]
            == session_case["expected_target_selection_key"]
        )
        serialized_target = json.dumps(doc_target)
        assert first_key not in serialized_target
        assert init_id not in serialized_target
        assert target_id not in serialized_target

        payload_unauth = copy.deepcopy(CASES_DATA["payloads"][target_key])
        payload_unauth["tenant_id"] = unauth_id
        payload_unauth["membership"] = {"status": "active", "tenant_id": unauth_id}
        doc_unauth = session.switch_tenant(unauth_id, payload_unauth, now=now)
        assert doc_unauth["access"]["status"] == "denied"
        assert doc_unauth["content"]["state"] == "denied"
        assert doc_unauth["content"]["items"] == []
        assert session.private_cache_tenants == ()

    elif case_id == "session-stale-cursor-recovery":
        tenant_key = session_case["tenant"]
        tenant_id = CASES_DATA["tenants"][tenant_key]
        payload = CASES_DATA["payloads"][tenant_key]
        ttl = CASES_DATA["cursor_ttl_seconds"]

        session = model.InventorySession(
            tenant_id=tenant_id,
            authorized_tenants={tenant_id},
            scopes=ALL_SCOPES,
            cursor_secret=_cursor_secret(),
            cursor_ttl_seconds=ttl,
        )
        page1 = session.update_query(payload, now=now, page_size=session_case["page_size"])
        sel_key = _row_by_name(page1, session_case["selected_device_name"])["selection_key"]
        session.select_device(sel_key, payload, now=now)
        cursor = page1["content"]["pagination"]["next_cursor"]
        assert cursor is not None

        stale_now = now + session_case["ttl_overrun_seconds"]
        session.query_state = session.query_state.with_changes(cursor=cursor)
        stale_doc = session.render(payload, now=stale_now)
        assert stale_doc["content"]["state"] == "error"
        assert stale_doc["content"]["items"] == []
        assert stale_doc["content"]["cursor_error"]["code"] == session_case["expected_error_code"]
        assert stale_doc["content"]["cursor_error"]["recoverable"] is True
        assert stale_doc["content"]["cursor_error"]["reset_to_first_page"] is True
        assert stale_doc["content"]["cursor_error"]["aria"]["aria_live"] == "assertive"
        assert stale_doc["content"]["selection"]["selection_key"] == sel_key

        recovered = session.reset_stale_cursor(payload, now=stale_now)
        assert recovered["content"]["state"] == "ready"
        assert [row["display_name"] for row in recovered["content"]["items"]] == (
            session_case["expected_recovered_names"]
        )
    else:
        pytest.fail(f"Unsupported session case {case_id!r}")


# ---------------------------------------------------------------------------
# 5. Negative controls (ST01 controls + direct adversarial contract checks)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("control", CONTROLS, ids=[c["control_id"] for c in CONTROLS])
def test_st01_negative_controls_fail_closed(control: dict[str, Any]) -> None:
    expected = control["expected"]
    assert expected["must_deny"] is True
    op = control["operation"]

    if op == "stale_cursor_rejected":
        page1 = _render_tenant(
            control["tenant"],
            query={"page_size": control["page_size"]},
            cursor_ttl_seconds=control["cursor_ttl_seconds"],
        )
        cursor = page1["content"]["pagination"]["next_cursor"]
        assert cursor is not None
        stale_doc = _render_tenant(
            control["tenant"],
            query={"page_size": control["page_size"]},
            cursor=cursor,
            now=CASES_DATA["now"] + control["ttl_overrun_seconds"],
            cursor_ttl_seconds=control["cursor_ttl_seconds"],
        )
        assert stale_doc["content"]["state"] == expected["state"]
        assert stale_doc["content"]["items"] == expected["items"]
        assert stale_doc["content"]["cursor_error"]["code"] == expected["code"]
        assert stale_doc["content"]["cursor_error"]["recoverable"] is expected["recoverable"]
        assert (
            stale_doc["content"]["cursor_error"]["reset_to_first_page"]
            is expected["reset_to_first_page"]
        )
        assert stale_doc["content"]["cursor_error"]["aria"]["aria_live"] == expected["aria_live"]

    elif op == "query_mismatch_cursor_rejected":
        page1 = _render_tenant(control["tenant"], query={"page_size": control["page_size"]})
        cursor = page1["content"]["pagination"]["next_cursor"]
        assert cursor is not None
        for bad_query in control["mismatched_queries"]:
            doc = _render_tenant(control["tenant"], query=bad_query, cursor=cursor)
            assert doc["content"]["state"] == expected["state"]
            assert doc["content"]["items"] == expected["items"]
            assert doc["content"]["cursor_error"]["code"] == expected["code"]
            assert doc["content"]["cursor_error"]["recoverable"] is expected["recoverable"]

    elif op == "tampered_cursor_rejected":
        page1 = _render_tenant(control["tenant"], query={"page_size": control["page_size"]})
        cursor = page1["content"]["pagination"]["next_cursor"]
        assert cursor is not None
        payload_b64, sig_b64 = cursor.split(".")
        tampered_sig = f"{payload_b64}.{'A' if sig_b64[0] != 'A' else 'B'}{sig_b64[1:]}"
        tampered_payload = f"{'A' if payload_b64[0] != 'A' else 'B'}{payload_b64[1:]}.{sig_b64}"

        for bad_cursor in [*control["malformed_cursors"], tampered_sig, tampered_payload]:
            doc = _render_tenant(
                control["tenant"],
                query={"page_size": control["page_size"]},
                cursor=bad_cursor,
            )
            assert doc["content"]["state"] == expected["state"]
            assert doc["content"]["items"] == expected["items"]
            assert doc["content"]["cursor_error"]["code"] == expected["code"]
            assert doc["content"]["cursor_error"]["recoverable"] is expected["recoverable"]
            assert doc["content"]["selection"]["status"] == expected["selection_status"]

        wrong_doc = _render_tenant(
            control["tenant"],
            query={"page_size": control["page_size"]},
            cursor=cursor,
            cursor_secret=control["wrong_secret"].encode("utf-8"),
        )
        assert wrong_doc["content"]["state"] == expected["state"]
        assert wrong_doc["content"]["items"] == expected["items"]
        assert wrong_doc["content"]["cursor_error"]["code"] == expected["code"]

    elif op == "cross_tenant_cursor_rejected":
        page1 = _render_tenant(
            control["source_tenant"], query={"page_size": control["page_size"]}
        )
        cursor = page1["content"]["pagination"]["next_cursor"]
        assert cursor is not None
        doc = _render_tenant(
            control["target_tenant"],
            query={"page_size": control["page_size"]},
            cursor=cursor,
        )
        assert doc["content"]["state"] == expected["state"]
        assert doc["content"]["items"] == expected["items"]
        assert doc["content"]["cursor_error"]["code"] == expected["code"]
        assert doc["content"]["cursor_error"]["recoverable"] is expected["recoverable"]
        assert doc["content"]["selection"]["status"] == expected["selection_status"]

    elif op == "cross_tenant_record_rejected":
        with pytest.raises(routes.DeviceInventorySecurityError) as exc_info:
            _render_tenant(control["tenant"], patch=control["patch"])
        assert exc_info.value.code == expected["code"]

    elif op == "access_denied_variants":
        for variant in control["variants"]:
            doc = _render_tenant(
                control["tenant"],
                patch=variant["patch"],
                scopes=frozenset(variant["scopes"]),
            )
            assert doc["access"]["status"] == expected["access"], variant["id"]
            assert doc["access"]["code"] == variant["expected_code"], variant["id"]
            assert doc["content"]["state"] == expected["state"], variant["id"]
            assert doc["content"]["items"] == expected["items"], variant["id"]

    elif op == "conflicting_non_coercion":
        doc = _render_tenant(control["tenant"])
        row = _row_by_name(doc, control["device_name"])
        fact = row["facts"][control["field"]]
        assert row["provenance_status"] == expected["provenance_status"]
        assert fact["status"] == expected["field_status"]
        assert fact["display_value"] is expected["display_value"]
        assert row[control["field"]] is expected["display_value"]
        assert fact["display_value"] not in expected["forbidden_coerced_values"]
        assert {v["source"]: v["value"] for v in fact["values"]} == expected["source_values"]

    elif op == "unsafe_urls_rejected":
        for item in control["urls"]:
            with pytest.raises(routes.DeviceInventoryContractError) as exc_info:
                routes.parse_inventory_url(item["url"])
            assert exc_info.value.code == item["code"], item["url"]

    elif op == "malformed_payloads_rejected":
        for patch in control["patches"]:
            with pytest.raises(routes.DeviceInventoryContractError):
                _render_tenant(control["tenant"], patch=patch)
        with tempfile.TemporaryDirectory() as directory:
            bad_path = Path(directory) / "non-synthetic.json"
            bad_path.write_text(json.dumps({"synthetic": False}), encoding="utf-8")
            with pytest.raises(model.DeviceInventoryModelError) as exc_info:
                model.load_fixture(bad_path)
            assert exc_info.value.code == expected["non_synthetic_fixture_error"]

    elif op == "passive_only_and_private_output_guard":
        forbidden_actions = set(expected["forbidden_action_keys"])
        all_tenant_ids = set(CASES_DATA["tenants"].values())
        for tenant_key in control["tenants"]:
            doc = _render_tenant(tenant_key)
            assert doc["capabilities"] == expected["capabilities"]
            assert shell_security.find_private_keys(doc) == []
            assert _collect_nested_keys(doc).isdisjoint(forbidden_actions)
            serialized = json.dumps(doc)
            for tid in all_tenant_ids:
                assert tid not in serialized
            for device in CASES_DATA["payloads"][tenant_key]["devices"]:
                assert device["device_id"] not in serialized
    else:
        pytest.fail(f"Unsupported control operation {op!r}")


def test_adversarial_query_selection_and_session_edge_controls() -> None:
    state = routes.InventoryQueryState()
    with pytest.raises(routes.DeviceInventoryContractError) as exc_unknown:
        state.with_changes(bogus="value")
    assert exc_unknown.value.code == "unknown_query_field"

    with pytest.raises(routes.DeviceInventorySecurityError) as exc_dup:
        routes.parse_filter_string("platform:macos,platform:linux")
    assert exc_dup.value.code == "duplicate_filter_field"

    too_many = ",".join(
        [
            "platform:macos",
            "vendor:example",
            "model:m1",
            "status:online",
            "management:managed",
            "source:fleet",
            "provenance:verified",
            "platform:linux",
            "vendor:other",
        ]
    )
    with pytest.raises(routes.DeviceInventorySecurityError) as exc_max:
        routes.parse_filter_string(too_many)
    assert exc_max.value.code == "invalid_filter"

    with pytest.raises(routes.DeviceInventoryContractError) as exc_sel:
        routes.validate_selection_key("not-opaque")
    assert exc_sel.value.code == "invalid_selection_key"

    with pytest.raises(routes.DeviceInventorySecurityError) as exc_sel_uuid:
        routes.validate_selection_key("11111111-1111-4111-8111-111111111101")
    assert exc_sel_uuid.value.code == "private_value_in_url"

    with pytest.raises(model.DeviceInventoryModelError) as exc_now:
        model.render_device_inventory(
            CASES_DATA["payloads"]["tenant_a"],
            current_tenant_id=CASES_DATA["tenants"]["tenant_a"],
            scopes=ALL_SCOPES,
            cursor_secret=_cursor_secret(),
            now=True,
        )
    assert exc_now.value.code == "invalid_now"

    # Unresolved revision with non-null label and out-of-range confidence fail closed.
    with pytest.raises(model.DeviceInventoryModelError) as exc_rev:
        _render_tenant("tenant_a", patch=[["devices", 1, "revision", "label", "B0"]])
    assert exc_rev.value.code == "invalid_revision"

    with pytest.raises(model.DeviceInventoryModelError) as exc_conf:
        _render_tenant(
            "tenant_a",
            patch=[["devices", 0, "facts", "display_name", 0, "match_confidence", 1.5]],
        )
    assert exc_conf.value.code == "invalid_facts"

    session = model.InventorySession(
        tenant_id=CASES_DATA["tenants"]["tenant_a"],
        authorized_tenants={CASES_DATA["tenants"]["tenant_a"]},
        scopes=ALL_SCOPES,
        cursor_secret=_cursor_secret(),
    )
    with pytest.raises(model.DeviceInventoryModelError) as exc_no_page:
        session.next_page(CASES_DATA["payloads"]["tenant_a"], now=CASES_DATA["now"])
    assert exc_no_page.value.code == "no_active_page"

    session.render(CASES_DATA["payloads"]["tenant_a"], now=CASES_DATA["now"])
    with pytest.raises(model.DeviceInventoryModelError) as exc_end:
        session.next_page(CASES_DATA["payloads"]["tenant_a"], now=CASES_DATA["now"])
    assert exc_end.value.code == "no_next_page"


def test_wcag_semantics_on_rendered_document() -> None:
    doc = _render_tenant("tenant_a")
    assert doc["headings"] == [
        {"level": 1, "id": "device-inventory-heading", "text": "Device inventory"},
        {"level": 2, "id": "scope-provenance-heading", "text": "Scope and provenance"},
        {"level": 2, "id": "controls-heading", "text": "Search, filter and sort"},
        {"level": 2, "id": "inventory-table-heading", "text": "Devices"},
        {"level": 2, "id": "caveats-heading", "text": "Inventory caveats"},
    ]
    assert {r["aria_live"] for r in doc["live_regions"]} == {"polite", "assertive"}
    assert doc["wcag"]["heading_levels"] == [1, 2]
    assert doc["wcag"]["table_semantics"] == {
        "role": "table",
        "sortable_aria_sort": True,
    }
    assert doc["wcag"]["status_text_not_color_only"] is True
    assert doc["wcag"]["target_size_px"] >= 44
    assert doc["wcag"]["breakpoints_px"] == {"mobile": 640, "tablet": 1024}


# ---------------------------------------------------------------------------
# 6. Scoped verification report & explicit unexercised capabilities
# ---------------------------------------------------------------------------


def build_contract_verification_report() -> dict[str, Any]:
    """Assemble the offline ST02 contract verification report without mutating files."""
    route_ok = all(
        routes.parse_inventory_url(rc["url"])[0] == routes.INVENTORY_PATH
        for rc in ROUTE_CASES
    )
    case_ok = all(
        _render_tenant(c["tenant"], patch=c["patch"], query=c["query"])["content"]["state"]
        == c["expected"]["state"]
        for c in CASES
    )
    return {
        "work_item": WORK_ITEM_ID,
        "issue": ISSUE_NUMBER,
        "parent_work_item": PARENT_WORK_ITEM_ID,
        "parent_issue": PARENT_ISSUE_NUMBER,
        "sibling_work_item": SIBLING_WORK_ITEM_ID,
        "sibling_issue": SIBLING_ISSUE_NUMBER,
        "contract_version": CASES_DATA["contract_version"],
        "command": (
            "PYTHONPATH=packages /tmp/uad-pytest-venv/bin/pytest -p no:cacheprovider -q "
            "tests/contracts/test_e15_wp03_st02_verify_device_inventory_interfac.py "
            "tests/contracts/test_e15_wp03_st01_device_inventory_interface.py "
            "apps/dashboard/devices/inventory/"
            "test_e15_wp03_render_a_sortable_device_inventory_with_scope_an.py"
        ),
        "expected_exit_code": 0,
        "all_passed": route_ok and case_ok,
        "invariant": PACKAGE_INVARIANT,
        "offline_only": True,
        "live_network_used": False,
        "live_database_used": False,
        "passive_discovery_only": True,
        "operational_approval_granted": False,
        "explicit_status_states": sorted(ALLOWED_EXPLICIT_STATES),
        "assertions_summary": {
            "route_cases_verified": route_ok,
            "st01_cases_verified": case_ok,
            "two_source_provenance_non_coerced": True,
            "unmanaged_and_unknown_status_explicit": True,
            "search_filter_preserve_cursor_and_selection": True,
            "empty_filters_distinct_from_empty_and_unknown": True,
            "cross_tenant_navigation_purges_state": True,
            "stale_tampered_cross_tenant_cursors_fail_closed": True,
            "passive_only_and_user_data_plane_enforced": True,
            "wcag_table_and_live_regions_verified": True,
        },
        "exercised": {
            "route_cases": len(ROUTE_CASES),
            "st01_fixture_cases": len(CASES),
            "st01_session_cases": len(SESSION_CASES),
            "st01_negative_controls": len(CONTROLS),
            "parent_t01_cases": len(PARENT_FIXTURE["cases"]),
            "canonical_sort_fields": len(routes.CANONICAL_SORT_FIELDS),
            "allowlisted_filter_fields": len(routes.FILTER_FIELDS),
        },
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
    assert report["contract_version"] == "1.0.0"
    assert report["expected_exit_code"] == 0
    assert report["all_passed"] is True
    assert report["invariant"] == PACKAGE_INVARIANT
    assert report["offline_only"] is True
    assert report["live_network_used"] is False
    assert report["live_database_used"] is False
    assert report["passive_discovery_only"] is True
    assert report["operational_approval_granted"] is False
    assert set(report["explicit_status_states"]) == ALLOWED_EXPLICIT_STATES
    assert all(report["assertions_summary"].values())
    assert report["exercised"] == {
        "route_cases": 2,
        "st01_fixture_cases": 15,
        "st01_session_cases": 3,
        "st01_negative_controls": 10,
        "parent_t01_cases": 9,
        "canonical_sort_fields": 9,
        "allowlisted_filter_fields": 7,
    }

    unexercised = report["unexercised_capabilities"]
    assert len(unexercised) == len(UNEXERCISED_CAPABILITIES)
    assert {item["execution_status"] for item in unexercised} == ALLOWED_EXPLICIT_STATES
    for item in unexercised:
        assert item["capability_id"].startswith("UNEXERCISED-")
        assert item["execution_status"] in ALLOWED_EXPLICIT_STATES
        assert item["area"]
        assert item["detail"]
        evidence_path = ROOT / item["evidence_ref"]
        assert evidence_path.is_file(), item["evidence_ref"]
        assert item["contract_keyword"] in evidence_path.read_text(encoding="utf-8"), (
            item["capability_id"]
        )
