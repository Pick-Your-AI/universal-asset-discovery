"""Offline contract verification suite for UAD-E11-WP10-T01-ST02 (#806).

Verifies the ChromeOS Managed Chrome Management Reports contract
(``docs/architecture/contracts/e11-10-chromeos-managed.md``) and parent
collector implementation
(``collectors/chromeos/managed/e11_wp10_chrome_management_policy.py`` and
``collectors/chromeos/managed/e11_wp10_chrome_management_reports.py``, #781)
against all sibling ST01 synthetic fixtures and negative controls under
``tests/fixtures/uad/e11/chromeos/managed/`` (#805) and the parent fixture
bundle ``collectors/chromeos/managed/fixtures.json``.

Package-specific invariant:
    Model device, app and managed browser records separately; unmanaged
    ChromeOS and missing scopes reported unknown.

Enforces explicit ``unknown``/``denied``/``unsupported``/``malformed``
separation, zero device-control commands, zero network I/O, three-collections
catalog isolation, and explicit unexercised-capability reporting.
100% offline, Python 3.12+ standard library only (plus pytest). Synthetic data only.
"""

from __future__ import annotations

import ast
import copy
import importlib.util
import json
from pathlib import Path
import re
import socket
import subprocess
import sys
from types import ModuleType
from typing import Any
import unittest.mock
import urllib.request

import pytest

ROOT = Path(__file__).resolve().parents[2]
MANAGED_DIR = ROOT / "collectors" / "chromeos" / "managed"
POLICY_PATH = MANAGED_DIR / "e11_wp10_chrome_management_policy.py"
REPORTS_PATH = MANAGED_DIR / "e11_wp10_chrome_management_reports.py"
PARENT_FIXTURES_PATH = MANAGED_DIR / "fixtures.json"

ST01_FIXTURE_DIR = ROOT / "tests" / "fixtures" / "uad" / "e11" / "chromeos" / "managed"
ST01_FIXTURES_PATH = ST01_FIXTURE_DIR / "fixtures.json"
ST01_EXPECTED_OUTPUTS_PATH = ST01_FIXTURE_DIR / "expected-outputs.json"
ST01_NEGATIVE_CONTROLS_PATH = ST01_FIXTURE_DIR / "negative-controls.json"

PARENT_TEST_PATH = (
    ROOT / "tests" / "contracts" / "test_e11_wp10_consume_approved_read_only_chrom.py"
)
ST01_TEST_PATH = (
    ROOT / "tests" / "contracts" / "test_e11_wp10_st01_build_offline_fixtures_chromeos.py"
)

CONTRACT_DOC_PATH = (
    ROOT / "docs" / "architecture" / "contracts" / "e11-10-chromeos-managed.md"
)
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"
OBSERVATION_SCHEMA_PATH = ROOT / "schemas" / "observations" / "v1.json"
PLATFORM_MATRIX_PATH = ROOT / "project" / "platform-matrix.yaml"

INVARIANT_STATEMENT = (
    "Model device, app and managed browser records separately; "
    "unmanaged ChromeOS and missing scopes reported unknown."
)

# Explicit record of capabilities intentionally not exercised in this offline
# contract verification suite (aligned with e11-10-chromeos-managed.md).
UNEXERCISED_CAPABILITIES: tuple[dict[str, str], ...] = (
    {
        "id": "live-google-workspace-chrome-enterprise-tenant",
        "capability": "Live Google Workspace / Chrome Enterprise Core tenant and Chrome Management API v1 HTTP calls",
        "reason": "Offline contract verification consumes recorded synthetic administrator export pages only; network I/O and OAuth token exchange are blocked.",
        "contract_reference": "Section 10: No live Google Workspace / Chrome Enterprise Core tenant or enrolled ChromeOS hardware device was contacted.",
        "doc_keyword": "chrome enterprise core tenant",
    },
    {
        "id": "live-enrolled-chromeos-hardware-replay",
        "capability": "Isolated Chrome Enterprise lab replay against enrolled ChromeOS hardware devices",
        "reason": "project/platform-matrix.yaml marks ChromeOS as not-yet-verified with evidence: null; no hardware lab device is attached.",
        "contract_reference": "Section 2 & Section 10: Platform-matrix replay for ChromeOS remains not-yet-verified until approved isolated lab enrollment evidence is recorded.",
        "doc_keyword": "not-yet-verified",
    },
    {
        "id": "live-postgresql-three-collections-persistence",
        "capability": "Live PostgreSQL persistence and schema isolation across user_data, hardware_catalog, and software_catalog",
        "reason": "Collector emits in-memory ParsedChromeReport, to_observation_envelope(), and catalog_projection() dicts without database I/O.",
        "contract_reference": "Section 1 & Section 6: Three-collections boundary verified in-memory only",
        "doc_keyword": "user_data",
    },
    {
        "id": "downstream-catalog-matching-and-compute-opt-in",
        "capability": "Downstream hardware/software catalog matching and separate compute participation opt-in",
        "reason": "Observation envelopes explicitly emit catalog_id=None and match_confidence=None; compute opt-in belongs to downstream stages.",
        "contract_reference": "Section 6: to_observation_envelope emits catalog_id: null and match_confidence: null",
        "doc_keyword": "catalog_id: null",
    },
)

STDLIB_MODULES_ALLOWED = frozenset(
    {
        "__future__",
        "collections.abc",
        "dataclasses",
        "datetime",
        "e11_wp10_chrome_management_policy",
        "hashlib",
        "importlib.util",
        "json",
        "pathlib",
        "re",
        "sys",
        "typing",
        "uuid",
    }
)

FORBIDDEN_RUNTIME_IMPORTS = frozenset(
    {
        "aiohttp",
        "ftplib",
        "http",
        "httpx",
        "os",
        "psycopg",
        "psycopg2",
        "requests",
        "shutil",
        "socket",
        "sqlite3",
        "ssl",
        "subprocess",
        "urllib",
    }
)

EXPECTED_ATTRS = {
    "status": lambda r: r.status,
    "management_state": lambda r: r.management_state,
    "partial_reasons": lambda r: list(r.partial_reasons),
    "missing_scopes": lambda r: list(r.missing_scopes),
    "device_records": lambda r: [x.to_dict() for x in r.device_records],
    "app_records": lambda r: [x.to_dict() for x in r.app_records],
    "managed_browser_records": lambda r: [x.to_dict() for x in r.managed_browser_records],
    "redacted_fields": lambda r: list(r.redacted_fields),
    "user_data_fields": lambda r: list(r.user_data_fields),
}

_UUID_LOWER_RX = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"
)
_MAC_RX = re.compile(r"\b(?:[0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}\b")


def _load_module(
    name: str,
    path: Path,
    *,
    temp_aliases: dict[str, ModuleType] | None = None,
) -> ModuleType:
    """Load a module using a per-WP sys.modules key before exec_module."""
    existing = sys.modules.get(name)
    if existing is not None and getattr(existing, "__file__", None) == str(path):
        return existing
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise ImportError(f"cannot create module spec for {path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod

    sentinel = object()
    saved: dict[str, Any] = {}
    if temp_aliases:
        for alias, target in temp_aliases.items():
            saved[alias] = sys.modules.get(alias, sentinel)
            sys.modules[alias] = target
    try:
        spec.loader.exec_module(mod)
    finally:
        for alias, prev in saved.items():
            if prev is sentinel:
                sys.modules.pop(alias, None)
            else:
                sys.modules[alias] = prev
    return mod


_SENTINEL_POLICY = sys.modules.get("e11_wp10_chrome_management_policy")
policy = _load_module("uad_e11_wp10_st02_chrome_management_policy", POLICY_PATH)
reports = _load_module(
    "uad_e11_wp10_st02_chrome_management_reports",
    REPORTS_PATH,
    temp_aliases={"e11_wp10_chrome_management_policy": policy},
)
_POLICY_ALIAS_RESTORED = (
    sys.modules.get("e11_wp10_chrome_management_policy") is _SENTINEL_POLICY
)

CONTRACT_DOC: str = CONTRACT_DOC_PATH.read_text(encoding="utf-8")
THREE_COLLECTIONS_DOC: str = THREE_COLLECTIONS_PATH.read_text(encoding="utf-8")
OBSERVATION_SCHEMA: dict[str, Any] = json.loads(
    OBSERVATION_SCHEMA_PATH.read_text(encoding="utf-8")
)
PLATFORM_MATRIX: dict[str, Any] = json.loads(
    PLATFORM_MATRIX_PATH.read_text(encoding="utf-8")
)
ST01_FIXTURE_DOC: dict[str, Any] = json.loads(
    ST01_FIXTURES_PATH.read_text(encoding="utf-8")
)
ST01_EXPECTED_DOC: dict[str, Any] = json.loads(
    ST01_EXPECTED_OUTPUTS_PATH.read_text(encoding="utf-8")
)
ST01_NEGATIVE_CONTROLS: dict[str, Any] = json.loads(
    ST01_NEGATIVE_CONTROLS_PATH.read_text(encoding="utf-8")
)
PARENT_FIXTURE_DOC: dict[str, Any] = json.loads(
    PARENT_FIXTURES_PATH.read_text(encoding="utf-8")
)

UNKNOWN_REASONS = frozenset(
    {
        reports.REASON_UNMANAGED_CHROMEOS,
        reports.REASON_UNKNOWN_ENROLLMENT,
        reports.REASON_MISSING_SCOPE,
        reports.REASON_API_PERMISSION_DENIED,
    }
)
DENIED_REASONS = frozenset({reports.REASON_API_ERROR})
UNSUPPORTED_REASONS = frozenset(
    {reports.REASON_UNSUPPORTED_REPORT, reports.REASON_DEVICE_CONTROL}
)
MALFORMED_REASONS = frozenset(
    {
        reports.REASON_RESPONSE_NOT_OBJECT,
        reports.REASON_MISSING_REPORT_PAYLOAD,
        reports.REASON_INVALID_REPORT_ITEM,
        reports.REASON_INVALID_PAGINATION,
        reports.REASON_PAGINATION_CYCLE,
        reports.REASON_PAGINATION_MISMATCH,
        reports.REASON_MISSING_APP_ID,
    }
)


@pytest.fixture(autouse=True)
def _forbid_live_network_and_subprocesses() -> Any:
    """Guarantee all tests remain 100% offline with zero subprocess or network I/O."""
    with (
        unittest.mock.patch.object(
            socket,
            "create_connection",
            side_effect=AssertionError("offline contract suite: no network"),
        ),
        unittest.mock.patch.object(
            socket.socket,
            "connect",
            side_effect=AssertionError("offline contract suite: no socket connect"),
        ),
        unittest.mock.patch.object(
            urllib.request,
            "urlopen",
            side_effect=AssertionError("offline contract suite: no urlopen"),
        ),
        unittest.mock.patch.object(
            subprocess,
            "run",
            side_effect=AssertionError("offline contract suite: no subprocess.run"),
        ),
        unittest.mock.patch.object(
            subprocess,
            "Popen",
            side_effect=AssertionError("offline contract suite: no subprocess.Popen"),
        ),
        unittest.mock.patch.object(
            subprocess,
            "call",
            side_effect=AssertionError("offline contract suite: no subprocess.call"),
        ),
        unittest.mock.patch.object(
            subprocess,
            "check_call",
            side_effect=AssertionError("offline contract suite: no subprocess.check_call"),
        ),
        unittest.mock.patch.object(
            subprocess,
            "check_output",
            side_effect=AssertionError("offline contract suite: no subprocess.check_output"),
        ),
    ):
        yield


def _build_scope(doc: dict[str, Any], case: dict[str, Any]) -> Any:
    merged = {**doc["base_scope"], **case["scope"]}
    if isinstance(merged.get("pagination"), dict):
        merged["pagination"] = reports.Pagination(**merged["pagination"])
    return reports.QueryScope(report_type=case["report_type"], **merged)


def _case_by_id(doc: dict[str, Any], case_id: str) -> dict[str, Any]:
    return next(c for c in doc["cases"] if c["id"] == case_id)


def _apply_mutation(document: dict[str, Any], mutation: dict[str, Any]) -> dict[str, Any]:
    mutated = copy.deepcopy(document)
    op = mutation["op"]
    if op == "set_top":
        mutated[mutation["key"]] = mutation["value"]
    elif op == "set_meta":
        mutated["chrome_management"][mutation["key"]] = mutation["value"]
    elif op == "duplicate_case_id":
        mutated["cases"][mutation["target_index"]]["id"] = mutated["cases"][
            mutation["source_index"]
        ]["id"]
    elif op == "set_case":
        mutated["cases"][mutation["index"]][mutation["key"]] = mutation["value"]
    elif op == "strip_tag":
        target = mutation["tag"]
        for case in mutated["cases"]:
            case["tags"] = [tag for tag in case["tags"] if tag != target]
    else:
        raise ValueError(f"unknown mutation op: {op!r}")
    return mutated


def _extract_marked_block(text: str, name: str) -> str:
    begin, end = f"<!-- BEGIN {name} -->", f"<!-- END {name} -->"
    assert text.count(begin) == 1 and text.count(end) == 1, name
    return text.split(begin, 1)[1].split(end, 1)[0].strip("\n")


def _extract_section(doc: str, heading: str) -> str:
    pattern = rf"^## {re.escape(heading)}\n(.*?)(?=^## |\Z)"
    match = re.search(pattern, doc, re.M | re.S)
    assert match is not None, f"Missing section '## {heading}' in contract document"
    return match.group(1)


def _assert_parsed_report_invariants(parsed: Any, scope: Any, case_id: str) -> dict[str, Any]:
    dumped = parsed.to_dict()
    assert dumped["source"] == reports.SOURCE, case_id
    assert dumped["api_service"] == policy.API_SERVICE, case_id
    assert dumped["api_version"] == policy.API_VERSION, case_id
    assert dumped["collection"] == "user_data", case_id
    assert dumped["zero_device_control_commands"] is True, case_id
    assert dumped["passive_only"] is True, case_id
    assert dumped["platform_matrix_status"] == "not-yet-verified", case_id
    assert dumped["status"] in reports.STATUSES, case_id
    assert dumped["query_scope"] == scope.to_dict(), case_id

    max_len = OBSERVATION_SCHEMA["properties"]["source_record_id"]["maxLength"]
    assert dumped["source_record_id"].startswith(
        f"chrome-mgmt:{scope.report_type}:"
    ), case_id
    assert 1 <= len(dumped["source_record_id"]) <= max_len, case_id

    if dumped["status"] == reports.STATUS_COMPLETE:
        assert dumped["partial_reasons"] == [], case_id
    else:
        assert len(dumped["partial_reasons"]) >= 1, case_id

    if dumped["status"] in {
        reports.STATUS_UNKNOWN,
        reports.STATUS_UNSUPPORTED,
        reports.STATUS_DENIED,
        reports.STATUS_MALFORMED,
    }:
        assert dumped["device_records"] == [], case_id
        assert dumped["app_records"] == [], case_id
        assert dumped["managed_browser_records"] == [], case_id

    assert "query_scope.tenant_id" in dumped["user_data_fields"], case_id
    assert "query_scope.customer_id" in dumped["user_data_fields"], case_id
    return dumped


def build_contract_verification_report() -> dict[str, Any]:
    """Build deterministic scoped verification report for UAD-E11-WP10-T01-ST02."""
    return {
        "work_item": "UAD-E11-WP10-T01-ST02",
        "issue": 806,
        "parent_issue": 781,
        "sibling_fixture_issue": 805,
        "contract": "uad.e11.chromeos.managed",
        "schema_version": reports.SCHEMA_VERSION,
        "invariant": INVARIANT_STATEMENT,
        "approved_reports": list(policy.APPROVED_REPORTS),
        "enrollment_states": list(policy.ENROLLMENT_STATES),
        "exercised": {
            "st01_cases": len(ST01_FIXTURE_DOC["cases"]),
            "parent_cases": len(PARENT_FIXTURE_DOC["cases"]),
            "invalid_scopes": len(ST01_NEGATIVE_CONTROLS["invalid_scopes"]),
            "invalid_pagination": len(ST01_NEGATIVE_CONTROLS["invalid_pagination"]),
            "invalid_fixtures": len(ST01_NEGATIVE_CONTROLS["invalid_fixtures"]),
            "unsupported_reports": len(ST01_NEGATIVE_CONTROLS["unsupported_reports"]),
            "refused_device_control_actions": len(
                ST01_NEGATIVE_CONTROLS["refused_device_control_actions"]
            ),
            "malformed_responses": len(ST01_NEGATIVE_CONTROLS["malformed_responses"]),
            "multi_page_exports": len(ST01_EXPECTED_DOC["multi_page_exports"]),
        },
        "offline_only": True,
        "live_network_used": False,
        "zero_device_control_commands": True,
        "unknown_denied_separated": True,
        "unexercised_capabilities": [dict(item) for item in UNEXERCISED_CAPABILITIES],
    }


# --- 1. Module loading, repo layout, AST safety, and doc/matrix alignment ---


def test_per_wp_sys_modules_registration_and_policy_binding() -> None:
    assert sys.modules["uad_e11_wp10_st02_chrome_management_policy"] is policy
    assert sys.modules["uad_e11_wp10_st02_chrome_management_reports"] is reports
    assert _POLICY_ALIAS_RESTORED
    assert reports.policy is policy
    assert policy.__file__ == str(POLICY_PATH)
    assert reports.__file__ == str(REPORTS_PATH)


def test_repo_deliverables_and_added_only_layout_invariants() -> None:
    for required in (
        POLICY_PATH,
        REPORTS_PATH,
        PARENT_FIXTURES_PATH,
        ST01_FIXTURES_PATH,
        ST01_EXPECTED_OUTPUTS_PATH,
        ST01_NEGATIVE_CONTROLS_PATH,
        PARENT_TEST_PATH,
        ST01_TEST_PATH,
        CONTRACT_DOC_PATH,
        THREE_COLLECTIONS_PATH,
        OBSERVATION_SCHEMA_PATH,
        PLATFORM_MATRIX_PATH,
    ):
        assert required.exists(), f"Missing required deliverable: {required}"

    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()
    assert not (ROOT / "db").exists()


def test_collector_modules_are_stdlib_only_with_zero_network_or_control() -> None:
    forbidden_calls = frozenset(
        {"socket", "create_connection", "urlopen", "Popen", "system", "connect", "bind", "listen"}
    )
    for path in (POLICY_PATH, REPORTS_PATH):
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    root_pkg = alias.name.split(".", 1)[0]
                    assert root_pkg not in FORBIDDEN_RUNTIME_IMPORTS, (path.name, alias.name)
                    assert alias.name in STDLIB_MODULES_ALLOWED, (path.name, alias.name)
            elif isinstance(node, ast.ImportFrom):
                assert node.module is not None
                root_pkg = node.module.split(".", 1)[0]
                assert root_pkg not in FORBIDDEN_RUNTIME_IMPORTS, (path.name, node.module)
                assert node.module in STDLIB_MODULES_ALLOWED, (path.name, node.module)
            elif isinstance(node, ast.Call):
                if isinstance(node.func, ast.Name):
                    assert node.func.id not in forbidden_calls, (path.name, node.func.id)
                elif isinstance(node.func, ast.Attribute):
                    assert node.func.attr not in forbidden_calls, (path.name, node.func.attr)

    for report_name, meta in policy.APPROVED_REPORTS.items():
        assert meta["http_method"] == "GET", report_name
        assert meta["required_scope"] == policy.REQUIRED_READONLY_SCOPE, report_name


def test_contract_doc_and_platform_matrix_alignment() -> None:
    assert "UAD-E11-WP10-T01" in CONTRACT_DOC
    assert "#781" in CONTRACT_DOC
    assert "#805" in CONTRACT_DOC
    assert "#806" in CONTRACT_DOC

    parent_fixture = reports.load_fixture(PARENT_FIXTURES_PATH)
    assert _extract_marked_block(CONTRACT_DOC, "FIELD POLICY TABLE") == (
        policy.render_field_policy_table()
    )
    assert _extract_marked_block(CONTRACT_DOC, "CASE TABLE") == (
        reports.render_case_table(parent_fixture)
    )

    assert "## 1. User Data Collection" in THREE_COLLECTIONS_DOC
    assert "## 2. Universal Hardware Catalog" in THREE_COLLECTIONS_DOC
    assert "## 3. Universal Software Catalog" in THREE_COLLECTIONS_DOC

    chromeos_entry = next(
        p for p in PLATFORM_MATRIX["platforms"] if p["platform"] == "ChromeOS"
    )
    assert chromeos_entry["status"] == "not-yet-verified"
    assert chromeos_entry["evidence"] is None


# --- 2. ST01 & parent fixture bundles and replay contract ------------------


def test_st01_and_parent_fixtures_are_synthetic_pinned_and_valid() -> None:
    st01 = reports.load_fixture(ST01_FIXTURES_PATH)
    parent = reports.load_fixture(PARENT_FIXTURES_PATH)
    for doc in (st01, parent):
        assert doc["synthetic"] is True
        meta = doc["chrome_management"]
        assert meta["documentation_root"] == policy.CHROME_MANAGEMENT_DOCS_ROOT
        assert meta["reports_reference"] == policy.CHROME_MANAGEMENT_REPORTS_REF
        assert meta["api_service"] == policy.API_SERVICE
        assert meta["api_version"] == policy.API_VERSION
        assert meta["read_at"] == policy.DOCUMENTATION_READ_AT
        assert meta["required_scope"] == policy.REQUIRED_READONLY_SCOPE
        assert meta["platform_matrix_platform"] == "ChromeOS"
        assert meta["platform_matrix_status"] == "not-yet-verified"

        report_types = {case["report_type"] for case in doc["cases"]}
        assert set(policy.APPROVED_REPORTS) <= report_types
        tags = {tag for case in doc["cases"] for tag in case["tags"]}
        assert reports.REQUIRED_TAGS <= tags

    st01_tags = {tag for case in st01["cases"] for tag in case["tags"]}
    assert {"allowed", "malformed", "denied", "empty", "device_control"} <= st01_tags

    st01_ids = [case["id"] for case in st01["cases"]]
    expected_ids = list(ST01_EXPECTED_DOC["cases"])
    assert set(st01_ids) == set(expected_ids)
    assert len(st01_ids) == len(expected_ids)

    assert ST01_EXPECTED_DOC["synthetic"] is True
    assert ST01_EXPECTED_DOC["contains_real_pii_or_serials"] is False
    assert ST01_NEGATIVE_CONTROLS["synthetic"] is True
    assert ST01_NEGATIVE_CONTROLS["contains_real_pii_or_serials"] is False
    assert (
        ST01_NEGATIVE_CONTROLS["contract"]
        == "uad.e11.chromeos.managed.negative_controls"
    )

    for path in (
        ST01_FIXTURES_PATH,
        ST01_EXPECTED_OUTPUTS_PATH,
        ST01_NEGATIVE_CONTROLS_PATH,
    ):
        raw = path.read_text(encoding="utf-8")
        assert "BEGIN " not in raw
        assert not re.search(r"AKIA[0-9A-Z]{16}", raw)
        assert not re.search(r"gh[pousr]_[A-Za-z0-9]{20,}", raw)
        for mac in _MAC_RX.findall(raw):
            assert mac.startswith("02:00:00:"), (path.name, mac)

    raw_st01 = ST01_FIXTURES_PATH.read_text(encoding="utf-8")
    assert _MAC_RX.findall(raw_st01)
    assert ".example.invalid" in raw_st01
    assert "SYNTH-" in raw_st01
    assert "EXAMPLE-" in raw_st01


@pytest.mark.parametrize(
    "case",
    ST01_FIXTURE_DOC["cases"],
    ids=[case["id"] for case in ST01_FIXTURE_DOC["cases"]],
)
def test_st01_fixture_case_matches_collector_and_expected_outputs(
    case: dict[str, Any],
) -> None:
    scope = _build_scope(ST01_FIXTURE_DOC, case)
    parsed = reports.consume_report_page(case["response"], scope)

    expected = case["expected"]
    for attr_name, getter in EXPECTED_ATTRS.items():
        assert getter(parsed) == expected[attr_name], (case["id"], attr_name)

    dumped = _assert_parsed_report_invariants(parsed, scope, case["id"])
    full_expected = ST01_EXPECTED_DOC["cases"][case["id"]]
    assert dumped["collection"] == full_expected["collection"]
    assert dumped["zero_device_control_commands"] is full_expected["zero_device_control_commands"]
    assert dumped["passive_only"] is full_expected["passive_only"]
    assert dumped["platform_matrix_status"] == full_expected["platform_matrix_status"]

    replay = reports.consume_report_page(copy.deepcopy(case["response"]), scope)
    assert parsed.source_record_id == replay.source_record_id

    projection = reports.catalog_projection(parsed)
    assert projection == full_expected["catalog_projection"], case["id"]

    env = reports.to_observation_envelope(
        parsed,
        source_id="bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb",
        ingested_at="2026-12-07T01:05:00Z",
    )
    assert set(OBSERVATION_SCHEMA["required"]) <= set(env.keys())
    for uuid_field in ("source_id", "device_id", "observation_id"):
        assert _UUID_LOWER_RX.fullmatch(env[uuid_field]), (case["id"], uuid_field)
    assert env["schema_version"] == "1.0.0"
    assert env["catalog_id"] is None
    assert env["match_confidence"] is None
    assert env["quality"] == full_expected["observation_quality"]
    assert (
        env["quality"]["state"]
        in OBSERVATION_SCHEMA["properties"]["quality"]["properties"]["state"]["enum"]
    )


@pytest.mark.parametrize(
    "case",
    PARENT_FIXTURE_DOC["cases"],
    ids=[case["id"] for case in PARENT_FIXTURE_DOC["cases"]],
)
def test_parent_fixture_case_matches_collector(case: dict[str, Any]) -> None:
    scope = _build_scope(PARENT_FIXTURE_DOC, case)
    parsed = reports.consume_report_page(case["response"], scope)

    expected = case["expected"]
    for attr_name, getter in EXPECTED_ATTRS.items():
        assert getter(parsed) == expected[attr_name], (case["id"], attr_name)

    _assert_parsed_report_invariants(parsed, scope, case["id"])
    proj = reports.catalog_projection(parsed)
    assert set(proj) == {"hardware_catalog", "software_catalog", "redacted_from_catalog"}
    env = reports.to_observation_envelope(
        parsed,
        source_id="bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb",
        ingested_at="2026-12-07T00:05:00Z",
    )
    assert set(OBSERVATION_SCHEMA["required"]) <= set(env.keys())


# --- 3. Package-specific invariants & unknown/denied/unsupported split ----


def test_package_invariant_device_app_and_managed_browser_modeled_separately() -> None:
    for doc, case_id in (
        (ST01_FIXTURE_DOC, "managed-installed-app-devices-separated"),
        (PARENT_FIXTURE_DOC, "managed-app-devices-separated"),
    ):
        case = _case_by_id(doc, case_id)
        parsed = reports.consume_report_page(case["response"], _build_scope(doc, case))
        assert len(parsed.device_records) == 1
        assert len(parsed.app_records) == 1
        assert len(parsed.managed_browser_records) == 1

        dev = parsed.device_records[0].to_dict()
        app = parsed.app_records[0].to_dict()
        br = parsed.managed_browser_records[0].to_dict()

        assert dev["record_kind"] == "device"
        assert app["record_kind"] == "app"
        assert br["record_kind"] == "managed_browser"
        assert br["profile_scoped"] is False
        assert "browserVersion" not in dev["fields"]
        assert "appId" not in dev["fields"]
        assert "osVersion" not in br["fields"]
        assert "appId" not in br["fields"]
        assert "osVersion" not in app["fields"]
        assert "browserVersion" not in app["fields"]
        assert "appId" in app["fields"]

    # Device-only reports never emit app or managed_browser records.
    for dev_case_id in (
        "managed-hardware-fleet-export",
        "managed-device-attention-export",
        "managed-device-aue-export",
    ):
        case = _case_by_id(ST01_FIXTURE_DOC, dev_case_id)
        parsed = reports.consume_report_page(
            case["response"], _build_scope(ST01_FIXTURE_DOC, case)
        )
        assert len(parsed.device_records) >= 1
        assert parsed.app_records == ()
        assert parsed.managed_browser_records == ()

    # App-only report never emits device or managed_browser records.
    app_case = _case_by_id(ST01_FIXTURE_DOC, "managed-installed-apps-page-0")
    app_parsed = reports.consume_report_page(
        app_case["response"], _build_scope(ST01_FIXTURE_DOC, app_case)
    )
    assert len(app_parsed.app_records) == 2
    assert app_parsed.device_records == ()
    assert app_parsed.managed_browser_records == ()

    # Managed browser reports model profile_scoped explicitly and never emit device/app records.
    for br_case_id, expected_profile_scoped in (
        ("managed-browser-versions-export", False),
        ("managed-browser-profile-versions-export", True),
        ("managed-browser-attention-export", False),
    ):
        case = _case_by_id(ST01_FIXTURE_DOC, br_case_id)
        parsed = reports.consume_report_page(
            case["response"], _build_scope(ST01_FIXTURE_DOC, case)
        )
        assert len(parsed.managed_browser_records) == 1
        assert parsed.managed_browser_records[0].profile_scoped is expected_profile_scoped
        assert parsed.device_records == ()
        assert parsed.app_records == ()


def test_package_invariant_unmanaged_chromeos_and_missing_scopes_report_unknown() -> None:
    for case_id, expected_mgmt in (
        ("unmanaged-chromeos-unknown", "unmanaged"),
        ("unknown-enrollment-state-unknown", "unknown"),
        ("missing-readonly-scope-unknown", "unknown"),
        ("api-permission-denied-unknown", "unknown"),
    ):
        case = _case_by_id(ST01_FIXTURE_DOC, case_id)
        parsed = reports.consume_report_page(
            case["response"], _build_scope(ST01_FIXTURE_DOC, case)
        )
        assert parsed.status == reports.STATUS_UNKNOWN, case_id
        assert parsed.status != reports.STATUS_DENIED, case_id
        assert parsed.status != reports.STATUS_UNSUPPORTED, case_id
        assert parsed.management_state == expected_mgmt, case_id
        assert parsed.device_records == (), case_id
        assert parsed.app_records == (), case_id
        assert parsed.managed_browser_records == (), case_id
        assert set(parsed.partial_reasons) <= UNKNOWN_REASONS, case_id

    # Missing required scope with only telemetry.readonly granted fails closed as unknown.
    scope_missing = reports.QueryScope(
        report_type="countChromeHardwareFleetDevices",
        tenant_id=ST01_FIXTURE_DOC["base_scope"]["tenant_id"],
        customer_id=ST01_FIXTURE_DOC["base_scope"]["customer_id"],
        enrollment_state="managed",
        granted_scopes=(policy.TELEMETRY_READONLY_SCOPE,),
        queried_at=ST01_FIXTURE_DOC["base_scope"]["queried_at"],
    )
    parsed_missing = reports.consume_report_page(
        {"modelReports": [{"report": "Example Chromebook", "count": "5"}]},
        scope_missing,
    )
    assert parsed_missing.status == reports.STATUS_UNKNOWN
    assert parsed_missing.management_state == policy.MANAGEMENT_UNKNOWN
    assert parsed_missing.missing_scopes == (policy.REQUIRED_READONLY_SCOPE,)
    assert parsed_missing.partial_reasons == (reports.REASON_MISSING_SCOPE,)
    assert parsed_missing.device_records == ()

    # API 403 insufficientPermissions maps to unknown (never denied).
    managed_scope = reports.QueryScope(
        report_type="countChromeVersions",
        **ST01_FIXTURE_DOC["base_scope"],
    )
    parsed_403 = reports.consume_report_page(
        {
            "error": {
                "code": 403,
                "status": "PERMISSION_DENIED",
                "message": "Synthetic insufficientPermissions",
                "errors": [{"reason": "insufficientPermissions"}],
            }
        },
        managed_scope,
    )
    assert parsed_403.status == reports.STATUS_UNKNOWN
    assert parsed_403.management_state == policy.MANAGEMENT_UNKNOWN
    assert parsed_403.missing_scopes == (policy.REQUIRED_READONLY_SCOPE,)
    assert parsed_403.partial_reasons == (
        reports.REASON_MISSING_SCOPE,
        reports.REASON_API_PERMISSION_DENIED,
    )


def test_explicit_unknown_vs_denied_vs_unsupported_vs_malformed_separation() -> None:
    assert UNKNOWN_REASONS.isdisjoint(DENIED_REASONS)
    assert UNKNOWN_REASONS.isdisjoint(UNSUPPORTED_REASONS)
    assert UNKNOWN_REASONS.isdisjoint(MALFORMED_REASONS)
    assert DENIED_REASONS.isdisjoint(UNSUPPORTED_REASONS)
    assert DENIED_REASONS.isdisjoint(MALFORMED_REASONS)
    assert UNSUPPORTED_REASONS.isdisjoint(MALFORMED_REASONS)

    # Non-permission API errors resolve to 'denied' (never 'unknown'), keeping managed state.
    denied_case = _case_by_id(ST01_FIXTURE_DOC, "denied-api-error-400")
    denied_parsed = reports.consume_report_page(
        denied_case["response"], _build_scope(ST01_FIXTURE_DOC, denied_case)
    )
    assert denied_parsed.status == reports.STATUS_DENIED
    assert denied_parsed.status != reports.STATUS_UNKNOWN
    assert denied_parsed.management_state == policy.MANAGEMENT_MANAGED
    assert denied_parsed.partial_reasons == (reports.REASON_API_ERROR,)
    assert denied_parsed.missing_scopes == ()

    # Rate-limited / transient 429 API error also resolves to 'denied'.
    managed_scope = reports.QueryScope(
        report_type="countChromeHardwareFleetDevices",
        **ST01_FIXTURE_DOC["base_scope"],
    )
    denied_429 = reports.consume_report_page(
        {
            "error": {
                "code": 429,
                "status": "RESOURCE_EXHAUSTED",
                "message": "Synthetic quota exhausted.",
            }
        },
        managed_scope,
    )
    assert denied_429.status == reports.STATUS_DENIED
    assert denied_429.partial_reasons == (reports.REASON_API_ERROR,)

    # Device-control refusal precedes enrollment and scope checks (fail closed as unsupported).
    unmanaged_control_scope = reports.QueryScope(
        report_type="wipeDevice",
        tenant_id=ST01_FIXTURE_DOC["base_scope"]["tenant_id"],
        customer_id=ST01_FIXTURE_DOC["base_scope"]["customer_id"],
        enrollment_state="unmanaged",
        granted_scopes=(),
        queried_at=ST01_FIXTURE_DOC["base_scope"]["queried_at"],
    )
    refused = reports.consume_report_page({}, unmanaged_control_scope)
    assert refused.status == reports.STATUS_UNSUPPORTED
    assert refused.partial_reasons == (reports.REASON_DEVICE_CONTROL,)
    assert refused.to_dict()["zero_device_control_commands"] is True
    assert refused.to_dict()["passive_only"] is True


# --- 4. Multi-page pagination, redaction, and catalog isolation -----------


def test_multi_page_admin_export_complete_truncated_cycle_and_mismatch() -> None:
    complete_exp = ST01_EXPECTED_DOC["multi_page_exports"]["complete_two_page_apps_export"]
    p0_case, p1_case = (
        _case_by_id(ST01_FIXTURE_DOC, cid) for cid in complete_exp["case_ids"]
    )
    s0 = _build_scope(ST01_FIXTURE_DOC, p0_case)
    s1 = _build_scope(ST01_FIXTURE_DOC, p1_case)

    complete = reports.consume_report_pages(
        [(s0, p0_case["response"]), (s1, p1_case["response"])]
    )
    assert complete["status"] == complete_exp["expected_status"]
    assert complete["page_count"] == complete_exp["expected_page_count"]
    assert complete["partial_reasons"] == complete_exp["expected_partial_reasons"]
    assert [r["fields"]["appId"] for r in complete["app_records"]] == complete_exp["expected_app_ids"]
    assert complete["zero_device_control_commands"] is True

    trunc_exp = ST01_EXPECTED_DOC["multi_page_exports"]["truncated_single_page_apps_export"]
    truncated = reports.consume_report_pages([(s0, p0_case["response"])])
    assert truncated["status"] == trunc_exp["expected_status"]
    assert truncated["page_count"] == trunc_exp["expected_page_count"]
    assert truncated["partial_reasons"] == trunc_exp["expected_partial_reasons"]
    assert [r["fields"]["appId"] for r in truncated["app_records"]] == trunc_exp["expected_app_ids"]

    mismatched_scope = reports.QueryScope(
        report_type="countInstalledApps",
        tenant_id=s1.tenant_id,
        customer_id=s1.customer_id,
        enrollment_state="managed",
        granted_scopes=s1.granted_scopes,
        queried_at=s1.queried_at,
        pagination=reports.Pagination(page_size=2, page_token="EXAMPLE-WRONG-TOKEN"),
    )
    mismatched = reports.consume_report_pages(
        [(s0, p0_case["response"]), (mismatched_scope, p1_case["response"])]
    )
    assert mismatched["status"] == reports.STATUS_MALFORMED
    assert reports.REASON_PAGINATION_MISMATCH in mismatched["partial_reasons"]

    cyclic_single = reports.consume_report_page(
        {**p1_case["response"], "nextPageToken": "EXAMPLE-ADMIN-PAGE-TOKEN-1"},
        s1,
    )
    assert cyclic_single.status == reports.STATUS_MALFORMED
    assert cyclic_single.partial_reasons == (reports.REASON_PAGINATION_CYCLE,)

    cyclic_multi = reports.consume_report_pages(
        [
            (s0, p0_case["response"]),
            (s1, {"installedApps": [], "nextPageToken": "EXAMPLE-ADMIN-PAGE-TOKEN-1"}),
        ]
    )
    assert cyclic_multi["status"] == reports.STATUS_MALFORMED
    assert reports.REASON_PAGINATION_CYCLE in cyclic_multi["partial_reasons"]

    empty_case = _case_by_id(ST01_FIXTURE_DOC, "managed-browser-versions-empty-terminal-page")
    empty_parsed = reports.consume_report_page(
        empty_case["response"], _build_scope(ST01_FIXTURE_DOC, empty_case)
    )
    assert empty_parsed.status == reports.STATUS_COMPLETE
    assert empty_parsed.managed_browser_records == ()

    with pytest.raises(reports.ChromeManagementContractError):
        reports.consume_report_pages([])


def test_redaction_and_three_collections_catalog_isolation() -> None:
    controls = ST01_NEGATIVE_CONTROLS["catalog_admission_controls"]
    forbidden_catalog = controls["forbidden_in_catalog_projection"]
    never_retained = controls["never_retained_secret_and_pii_values"]

    for doc in (ST01_FIXTURE_DOC, PARENT_FIXTURE_DOC):
        for case in doc["cases"]:
            parsed = reports.consume_report_page(case["response"], _build_scope(doc, case))
            serialized_record = json.dumps(parsed.to_dict())
            env_serialized = json.dumps(
                reports.to_observation_envelope(
                    parsed,
                    source_id="bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb",
                    ingested_at="2026-12-07T01:05:00Z",
                )
            )
            for marker in never_retained:
                assert marker not in serialized_record, (case["id"], marker)
                assert marker not in env_serialized, (case["id"], marker)

            proj = reports.catalog_projection(parsed)
            proj_serialized = json.dumps(proj)
            for token in forbidden_catalog:
                assert token not in proj_serialized, (case["id"], token)

    for field in controls["user_data_only_fields"]:
        assert policy.catalog_admission(f"record.{field}") == "user_data_only", field
    for field in controls["catalog_safe_fields"]:
        assert policy.catalog_admission(f"record.{field}") == "catalog_safe", field

    # Every key in ALWAYS_REDACTED_FIELDS is stripped by value and logged by key name only.
    redacted_payload = {
        key: f"SYNTH-NEVER-RETAINED-{idx}"
        for idx, key in enumerate(sorted(policy.ALWAYS_REDACTED_FIELDS))
    }
    redacted_payload["devices"] = [
        {
            "deviceId": "EXAMPLE-CHROME-DEVICE-9999",
            "osVersion": "131.0.6778.96",
            "serialNumber": "SYNTH-NESTED-SERIAL-9999",
        }
    ]
    scope = reports.QueryScope(
        report_type="findInstalledAppDevices",
        **{**ST01_FIXTURE_DOC["base_scope"], "app_id": "example-cros-app-9999"},
    )
    parsed_redacted = reports.consume_report_page(redacted_payload, scope)
    assert set(parsed_redacted.redacted_fields) == policy.ALWAYS_REDACTED_FIELDS
    serialized = json.dumps(parsed_redacted.to_dict())
    assert "SYNTH-NEVER-RETAINED-" not in serialized
    assert "SYNTH-NESTED-SERIAL-9999" not in serialized

    # Defensive guard: catalog_projection strips injected user_data fields from record dicts.
    tampered = reports.ParsedChromeReport(
        scope=parsed_redacted.scope,
        status=parsed_redacted.status,
        management_state=parsed_redacted.management_state,
        partial_reasons=(),
        missing_scopes=(),
        device_records=(
            reports.DeviceRecord(
                report_type="countChromeDevicesReachingAutoExpirationDate",
                management_state="managed",
                fields={
                    "model": "Example Chromebook Plus 14",
                    "serialNumber": "SYNTH-TAMPERED-SERIAL",
                    "deviceId": "EXAMPLE-TAMPERED-DEVICE-ID",
                },
            ),
        ),
        app_records=(),
        managed_browser_records=(),
        response_pagination=None,
        errors=(),
        redacted_fields=(),
        user_data_fields=("device_records[0].serialNumber",),
        source_record_id=parsed_redacted.source_record_id,
    )
    tampered_proj = reports.catalog_projection(tampered)
    assert tampered_proj["hardware_catalog"] == [{"model": "Example Chromebook Plus 14"}]
    assert "SYNTH-TAMPERED-SERIAL" not in json.dumps(tampered_proj)
    assert "EXAMPLE-TAMPERED-DEVICE-ID" not in json.dumps(tampered_proj)


# --- 5. All ST01 negative controls & boundary conditions ------------------


@pytest.mark.parametrize(
    "case",
    ST01_NEGATIVE_CONTROLS["invalid_scopes"],
    ids=[case["id"] for case in ST01_NEGATIVE_CONTROLS["invalid_scopes"]],
)
def test_negative_control_invalid_scope_fails_closed(case: dict[str, Any]) -> None:
    data = {
        **ST01_FIXTURE_DOC["base_scope"],
        "report_type": "countChromeVersions",
        **case["override"],
    }
    with pytest.raises(reports.ChromeManagementContractError) as exc_info:
        reports.QueryScope(**data)
    assert case["expected_error"] in str(exc_info.value)


@pytest.mark.parametrize(
    "case",
    ST01_NEGATIVE_CONTROLS["invalid_pagination"],
    ids=[case["id"] for case in ST01_NEGATIVE_CONTROLS["invalid_pagination"]],
)
def test_negative_control_invalid_pagination_fails_closed(case: dict[str, Any]) -> None:
    with pytest.raises(reports.ChromeManagementContractError) as exc_info:
        reports.Pagination(**case["override"])
    assert case["expected_error"] in str(exc_info.value)


@pytest.mark.parametrize(
    "case",
    ST01_NEGATIVE_CONTROLS["invalid_fixtures"],
    ids=[case["id"] for case in ST01_NEGATIVE_CONTROLS["invalid_fixtures"]],
)
def test_negative_control_invalid_fixture_fails_closed(case: dict[str, Any]) -> None:
    mutated = _apply_mutation(ST01_FIXTURE_DOC, case["mutation"])
    with pytest.raises(reports.ChromeManagementContractError) as exc_info:
        reports.validate_fixture(mutated)
    assert case["expected_error"] in str(exc_info.value)


@pytest.mark.parametrize("report_name", ST01_NEGATIVE_CONTROLS["unsupported_reports"])
def test_negative_control_unsupported_report_fails_closed(report_name: str) -> None:
    assert policy.classify_report(report_name) == "unsupported_report"
    if report_name:
        scope = reports.QueryScope(
            **{**ST01_FIXTURE_DOC["base_scope"], "report_type": report_name}
        )
        parsed = reports.consume_report_page({"unexpected": []}, scope)
        assert parsed.status == reports.STATUS_UNSUPPORTED
        assert parsed.partial_reasons == (reports.REASON_UNSUPPORTED_REPORT,)
        assert parsed.device_records == ()
        assert parsed.app_records == ()
        assert parsed.managed_browser_records == ()


@pytest.mark.parametrize(
    "action", ST01_NEGATIVE_CONTROLS["refused_device_control_actions"]
)
def test_negative_control_device_control_action_fails_closed(action: str) -> None:
    assert policy.classify_report(action) == "refused_control"
    scope = reports.QueryScope(
        **{**ST01_FIXTURE_DOC["base_scope"], "report_type": action}
    )
    parsed = reports.consume_report_page(
        {"serialNumber": "SYNTH-CHROME-NEVER-KEPT"}, scope
    )
    assert parsed.status == reports.STATUS_UNSUPPORTED
    assert parsed.partial_reasons == (reports.REASON_DEVICE_CONTROL,)
    assert parsed.device_records == ()
    assert parsed.app_records == ()
    assert parsed.managed_browser_records == ()
    assert parsed.to_dict()["zero_device_control_commands"] is True


def test_refused_device_control_controls_cover_policy_set() -> None:
    assert set(ST01_NEGATIVE_CONTROLS["refused_device_control_actions"]) == set(
        policy.DEVICE_CONTROL_OR_WRITE_ACTIONS
    )


@pytest.mark.parametrize(
    "case",
    ST01_NEGATIVE_CONTROLS["malformed_responses"],
    ids=[case["id"] for case in ST01_NEGATIVE_CONTROLS["malformed_responses"]],
)
def test_negative_control_malformed_response_fails_closed(case: dict[str, Any]) -> None:
    scope_data = {
        **ST01_FIXTURE_DOC["base_scope"],
        "report_type": case["report_type"],
        **case["scope_override"],
    }
    scope = reports.QueryScope(**scope_data)
    parsed = reports.consume_report_page(case["response"], scope)
    assert parsed.status == case["expected_status"]
    assert parsed.partial_reasons == (case["expected_reason"],)
    assert parsed.device_records == ()
    assert parsed.app_records == ()
    assert parsed.managed_browser_records == ()


def test_boundary_guards_error_sanitization_and_type_checks(tmp_path: Path) -> None:
    scope = reports.QueryScope(
        report_type="countChromeVersions", **ST01_FIXTURE_DOC["base_scope"]
    )
    overlong = "line1\n\t" + ("x" * (policy.MAX_ERROR_DESCRIPTION + 50))
    err_parsed = reports.consume_report_page(
        {
            "error": {
                "code": True,
                "status": "  INVALID_ARGUMENT  ",
                "message": overlong,
            }
        },
        scope,
    )
    assert err_parsed.status == reports.STATUS_DENIED
    assert err_parsed.errors[0]["code"] is None
    assert err_parsed.errors[0]["status"] == "INVALID_ARGUMENT"
    assert len(err_parsed.errors[0]["message"]) == policy.MAX_ERROR_DESCRIPTION

    bad_err = reports.consume_report_page({"error": "not-an-object"}, scope)
    assert bad_err.status == reports.STATUS_DENIED
    assert bad_err.errors[0]["status"] == "INVALID_ERROR"

    with pytest.raises(reports.ChromeManagementContractError, match="QueryScope"):
        reports.consume_report_page({}, "not-a-scope")  # type: ignore[arg-type]
    with pytest.raises(reports.ChromeManagementContractError, match="ParsedChromeReport"):
        reports.catalog_projection({})  # type: ignore[arg-type]
    with pytest.raises(reports.ChromeManagementContractError, match="ParsedChromeReport"):
        reports.to_observation_envelope(
            {},  # type: ignore[arg-type]
            source_id="bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb",
            ingested_at="2026-12-07T01:05:00Z",
        )
    with pytest.raises(reports.ChromeManagementContractError, match="source_id"):
        reports.to_observation_envelope(
            err_parsed,
            source_id="not-a-uuid",
            ingested_at="2026-12-07T01:05:00Z",
        )
    with pytest.raises(reports.ChromeManagementContractError, match="ingested_at"):
        reports.to_observation_envelope(
            err_parsed,
            source_id="bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb",
            ingested_at="2026-12-07 01:05:00",
        )
    with pytest.raises(ValueError, match="field_path"):
        policy.catalog_admission("")

    bad_json = tmp_path / "broken.json"
    bad_json.write_text("{not-json", encoding="utf-8")
    with pytest.raises(reports.ChromeManagementContractError, match="invalid JSON"):
        reports.load_fixture(bad_json)
    with pytest.raises(reports.ChromeManagementContractError, match="cannot read fixture"):
        reports.load_fixture(tmp_path / "missing.json")


# --- 6. Scoped verification report & explicit unexercised capabilities ----


def test_scoped_verification_report_and_unexercised_capabilities() -> None:
    report = build_contract_verification_report()
    assert report["work_item"] == "UAD-E11-WP10-T01-ST02"
    assert report["issue"] == 806
    assert report["parent_issue"] == 781
    assert report["sibling_fixture_issue"] == 805
    assert report["contract"] == "uad.e11.chromeos.managed"
    assert report["schema_version"] == reports.SCHEMA_VERSION
    assert report["invariant"] == INVARIANT_STATEMENT
    assert report["offline_only"] is True
    assert report["live_network_used"] is False
    assert report["zero_device_control_commands"] is True
    assert report["unknown_denied_separated"] is True
    assert set(report["approved_reports"]) == set(policy.APPROVED_REPORTS)
    assert report["enrollment_states"] == ["managed", "unmanaged", "unknown"]
    assert report["exercised"] == {
        "st01_cases": 19,
        "parent_cases": 20,
        "invalid_scopes": 10,
        "invalid_pagination": 6,
        "invalid_fixtures": 11,
        "unsupported_reports": 6,
        "refused_device_control_actions": 15,
        "malformed_responses": 6,
        "multi_page_exports": 2,
    }

    doc_lower = CONTRACT_DOC.lower()
    deferred_section = _extract_section(
        CONTRACT_DOC, "10. Deferred and unexercised"
    ).lower()
    assert "not-yet-verified" in deferred_section

    unexercised = report["unexercised_capabilities"]
    assert len(unexercised) >= 4
    seen_ids: set[str] = set()
    for item in unexercised:
        assert set(item) == {
            "id",
            "capability",
            "reason",
            "contract_reference",
            "doc_keyword",
        }
        assert all(isinstance(v, str) and v.strip() for v in item.values())
        assert item["id"] not in seen_ids
        seen_ids.add(item["id"])
        assert item["doc_keyword"] in doc_lower
        assert not re.search(r"/(?:Users|home)/", item["reason"])
