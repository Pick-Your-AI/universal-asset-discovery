"""Offline contract verification suite for UAD-E11-WP07-T01-ST02 (#800).

Verifies the Apple MDM inventory parser contract
(``docs/architecture/contracts/e11-07-apple-mdm.md``) and parent collector
implementation (``collectors/apple/mdm/apple_mdm.py`` and
``collectors/apple/mdm/apple_mdm_policy.py``, #778) against the sibling ST01
synthetic fixtures under ``tests/fixtures/uad/e11/apple/mdm/`` (#799) and the
parent fixture file ``collectors/apple/mdm/fixtures.json``.

Package-specific invariant:
    Output source-scoped records with device/user enrollment, query time and
    partial-status reason; no device-control commands.

Offline, Python 3.12+ standard library only (plus pytest). Synthetic data only.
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
import tempfile
from types import ModuleType
from typing import Any
import unittest.mock
import urllib.request

import pytest

ROOT = Path(__file__).resolve().parents[2]
MDM_DIR = ROOT / "collectors" / "apple" / "mdm"
POLICY_PATH = MDM_DIR / "apple_mdm_policy.py"
COLLECTOR_PATH = MDM_DIR / "apple_mdm.py"
PARENT_FIXTURES_PATH = MDM_DIR / "fixtures.json"

ST01_FIXTURE_DIR = ROOT / "tests" / "fixtures" / "uad" / "e11" / "apple" / "mdm"
ST01_FIXTURES_PATH = ST01_FIXTURE_DIR / "fixtures.json"
ST01_NEGATIVE_CONTROLS_PATH = ST01_FIXTURE_DIR / "negative-controls.json"

CONTRACT_DOC_PATH = ROOT / "docs" / "architecture" / "contracts" / "e11-07-apple-mdm.md"
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"
OBSERVATION_SCHEMA_PATH = ROOT / "schemas" / "observations" / "v1.json"
PLATFORM_MATRIX_PATH = ROOT / "project" / "platform-matrix.yaml"

INVARIANT_STATEMENT = (
    "Output source-scoped records with device/user enrollment, query time and "
    "partial-status reason; no device-control commands."
)

# Explicit record of capabilities intentionally not exercised in this offline
# contract verification suite (aligned with Section 12 of e11-07-apple-mdm.md).
UNEXERCISED_CAPABILITIES: tuple[dict[str, str], ...] = (
    {
        "id": "live-mdm-service-and-apns",
        "capability": "Live Apple MDM server connection, enrolled device polling, and APNs push certificates",
        "reason": "Offline verification only consumes recorded synthetic JSON payloads; live MDM/APNs I/O is blocked.",
        "contract_section_12_keyword": "live mdm service",
    },
    {
        "id": "platform-matrix-hardware-replay",
        "capability": "Approved device replay across macOS Intel, macOS Apple Silicon, iPhone, and iPad",
        "reason": "project/platform-matrix.yaml keeps all Apple platforms not-yet-verified with evidence: null.",
        "contract_section_12_keyword": "platform-matrix replay",
    },
    {
        "id": "declarative-device-management",
        "capability": "Apple Declarative Device Management (DDM) status items and subscriptions",
        "reason": "Explicitly deferred to a separate integration outside the three legacy MDM inventory commands.",
        "contract_section_12_keyword": "declarative device management",
    },
    {
        "id": "non-matrix-apple-platforms",
        "capability": "tvOS, watchOS, visionOS, and Mac Catalyst inventory replay",
        "reason": "Upstream availability is pinned in policy metadata only; those platforms are outside project_platforms.",
        "contract_section_12_keyword": "tvos",
    },
    {
        "id": "live-postgresql-user-data-persistence",
        "capability": "PostgreSQL user_data, hardware_catalog, and software_catalog SQL persistence",
        "reason": "Parser produces in-memory ParsedInventory dicts and catalog_projection() without database I/O; Section 12 notes synthetic/offline scope.",
        "contract_section_12_keyword": "apple push certificate",
    },
)

STDLIB_MODULES_ALLOWED = frozenset(
    {
        "__future__",
        "apple_mdm_policy",
        "collections.abc",
        "dataclasses",
        "datetime",
        "hashlib",
        "json",
        "pathlib",
        "re",
        "typing",
    }
)

FORBIDDEN_RUNTIME_IMPORTS = frozenset(
    {
        "aiohttp",
        "http",
        "httpx",
        "os",
        "plistlib",
        "psycopg",
        "psycopg2",
        "requests",
        "shutil",
        "socket",
        "sqlite3",
        "subprocess",
        "urllib",
    }
)

EXPECTED_ATTRS = {
    "status": lambda record: record.status,
    "partial_reasons": lambda record: list(record.partial_reasons),
    "enrollment_identifiers": lambda record: dict(record.enrollment_identifiers),
    "device_information": lambda record: dict(record.device_information),
    "installed_applications": lambda record: [
        dict(app) for app in record.installed_applications
    ],
    "security_info": lambda record: dict(record.security_info),
    "redacted_fields": lambda record: list(record.redacted_fields),
    "user_data_fields": lambda record: list(record.user_data_fields),
}

_UUID_LOWER_RX = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"
)
_UTC_Z_RX = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z$")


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


policy = _load_module("uad_e11_wp07_st02_apple_mdm_policy", POLICY_PATH)
mdm = _load_module(
    "uad_e11_wp07_st02_apple_mdm",
    COLLECTOR_PATH,
    temp_aliases={"apple_mdm_policy": policy},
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
ST01_NEGATIVE_CONTROLS: dict[str, Any] = json.loads(
    ST01_NEGATIVE_CONTROLS_PATH.read_text(encoding="utf-8")
)
PARENT_FIXTURE_DOC: dict[str, Any] = json.loads(
    PARENT_FIXTURES_PATH.read_text(encoding="utf-8")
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
    ):
        yield


def _build_scope(base_scope: dict[str, Any], case: dict[str, Any]) -> Any:
    merged = {**base_scope, **case["scope"]}
    if merged.get("pagination") is not None:
        merged["pagination"] = mdm.Pagination(**merged["pagination"])
    return mdm.QueryScope(command=case["command"], **merged)


def _apply_mutation(document: dict[str, Any], mutation: dict[str, Any]) -> dict[str, Any]:
    mutated = copy.deepcopy(document)
    op = mutation["op"]
    if op == "set_top":
        mutated[mutation["key"]] = mutation["value"]
    elif op == "set_apple_mdm":
        mutated["apple_mdm"][mutation["key"]] = mutation["value"]
    elif op == "duplicate_case_id":
        mutated["cases"][mutation["target_index"]]["id"] = mutated["cases"][
            mutation["source_index"]
        ]["id"]
    elif op == "set_case":
        mutated["cases"][mutation["index"]][mutation["key"]] = mutation["value"]
    elif op == "set_case_expected":
        mutated["cases"][mutation["index"]]["expected"][mutation["key"]] = mutation[
            "value"
        ]
    elif op == "set_case_scope":
        mutated["cases"][mutation["index"]]["scope"][mutation["key"]] = mutation[
            "value"
        ]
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


def _assert_source_scoped_record_invariants(
    record: Any, scope: Any, case_id: str
) -> dict[str, Any]:
    dumped = record.to_dict()
    assert dumped["source"] == "apple_mdm", case_id
    assert dumped["collection"] == "user_data", case_id
    assert dumped["zero_device_control_commands"] is True, case_id
    assert dumped["status"] in mdm.STATUSES, case_id

    # source_record_id format & schema envelope bounds
    max_len = OBSERVATION_SCHEMA["properties"]["source_record_id"]["maxLength"]
    assert dumped["source_record_id"].startswith(f"apple-mdm:{scope.command}:"), case_id
    assert 1 <= len(dumped["source_record_id"]) <= max_len, case_id

    # QueryScope retention: tenant/device UUIDs, enrollment mode, command, UTC Z timestamp, pagination
    qs = dumped["query_scope"]
    assert qs == scope.to_dict(), case_id
    assert _UUID_LOWER_RX.fullmatch(qs["tenant_id"]), case_id
    assert _UUID_LOWER_RX.fullmatch(qs["device_id"]), case_id
    assert qs["enrollment_mode"] in {
        policy.SUPERVISED,
        policy.BYOD_USER_ENROLLMENT,
        policy.UNKNOWN_ENROLLMENT,
    }, case_id
    assert _UTC_Z_RX.fullmatch(qs["queried_at"]), case_id

    # Complete records have no partial_reasons; non-complete records must state explicit reason(s)
    if dumped["status"] == mdm.STATUS_COMPLETE:
        assert dumped["partial_reasons"] == [], case_id
    else:
        assert len(dumped["partial_reasons"]) >= 1, case_id

    # User-data fields must include tenant_id and device_id lineage
    assert "query_scope.tenant_id" in dumped["user_data_fields"], case_id
    assert "query_scope.device_id" in dumped["user_data_fields"], case_id
    return dumped


def build_contract_verification_report() -> dict[str, Any]:
    """Build deterministic scoped verification report for UAD-E11-WP07-T01-ST02."""
    return {
        "work_item": "UAD-E11-WP07-T01-ST02",
        "issue": 800,
        "parent_issue": 778,
        "sibling_fixture_issue": 799,
        "contract": "uad.e11.apple.mdm",
        "schema_version": mdm.SCHEMA_VERSION,
        "invariant": INVARIANT_STATEMENT,
        "approved_commands": list(policy.INVENTORY_COMMANDS),
        "enrollment_modes": [
            policy.SUPERVISED,
            policy.BYOD_USER_ENROLLMENT,
            policy.UNKNOWN_ENROLLMENT,
        ],
        "exercised": {
            "st01_cases": len(ST01_FIXTURE_DOC["cases"]),
            "parent_cases": len(PARENT_FIXTURE_DOC["cases"]),
            "invalid_scopes": len(ST01_NEGATIVE_CONTROLS["invalid_scopes"]),
            "invalid_fixtures": len(ST01_NEGATIVE_CONTROLS["invalid_fixtures"]),
            "refused_commands": len(ST01_NEGATIVE_CONTROLS["refused_commands"]),
        },
        "offline_only": True,
        "live_network_used": False,
        "zero_device_control_commands": True,
        "unknown_denied_separated": True,
        "unexercised_capabilities": [dict(item) for item in UNEXERCISED_CAPABILITIES],
    }


# --- 1. Module loading, offline AST safety, and doc/matrix alignment -------


def test_per_wp_sys_modules_registration_and_policy_binding() -> None:
    assert sys.modules["uad_e11_wp07_st02_apple_mdm_policy"] is policy
    assert sys.modules["uad_e11_wp07_st02_apple_mdm"] is mdm
    assert mdm.policy is policy
    assert policy.__file__ == str(POLICY_PATH)
    assert mdm.__file__ == str(COLLECTOR_PATH)


def test_collector_modules_are_stdlib_only_and_free_of_io_or_control_dispatch() -> None:
    for path in (POLICY_PATH, COLLECTOR_PATH):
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

    assert policy.INVENTORY_COMMANDS == (
        "DeviceInformation",
        "InstalledApplicationList",
        "SecurityInfo",
    )


def test_contract_doc_and_platform_matrix_alignment() -> None:
    assert "UAD-E11-WP07-T01" in CONTRACT_DOC
    assert "#778" in CONTRACT_DOC
    assert "#799" in CONTRACT_DOC
    assert "#800" in CONTRACT_DOC

    parent_fixture = mdm.load_fixture(PARENT_FIXTURES_PATH)
    assert _extract_marked_block(CONTRACT_DOC, "FIELD POLICY TABLE") == (
        policy.render_field_policy_table()
    )
    assert _extract_marked_block(CONTRACT_DOC, "CASE TABLE") == (
        mdm.render_case_table(parent_fixture)
    )

    # three-collections.md defines the three independent collections
    assert "## 1. User Data Collection" in THREE_COLLECTIONS_DOC
    assert "## 2. Universal Hardware Catalog" in THREE_COLLECTIONS_DOC
    assert "## 3. Universal Software Catalog" in THREE_COLLECTIONS_DOC

    # Platform matrix status for Apple platforms remains not-yet-verified
    by_platform = {entry["platform"]: entry for entry in PLATFORM_MATRIX["platforms"]}
    for name in ("macOS Intel", "macOS Apple Silicon", "iPhone", "iPad"):
        assert by_platform[name]["status"] == "not-yet-verified", name
        assert by_platform[name]["evidence"] is None, name


# --- 2. ST01 & parent fixture bundles and replay contract ------------------


def test_st01_and_parent_fixtures_are_synthetic_pinned_and_valid() -> None:
    st01 = mdm.load_fixture(ST01_FIXTURES_PATH)
    parent = mdm.load_fixture(PARENT_FIXTURES_PATH)
    for doc in (st01, parent):
        assert doc["synthetic"] is True
        assert doc["apple_mdm"]["documentation_root"] == policy.APPLE_MDM_DOCUMENTATION_ROOT
        assert doc["apple_mdm"]["read_at"] == policy.DOCUMENTATION_READ_AT
        assert set(doc["apple_mdm"]["project_platforms"]) == policy.PROJECT_PLATFORMS
        assert doc["apple_mdm"]["platform_matrix_status"] == "not-yet-verified"
        assert set(policy.INVENTORY_COMMANDS) <= {c["command"] for c in doc["cases"]}
        assert mdm.REQUIRED_TAGS <= {tag for c in doc["cases"] for tag in c["tags"]}

    assert ST01_NEGATIVE_CONTROLS["synthetic"] is True
    assert ST01_NEGATIVE_CONTROLS["contract"] == "uad.e11.apple.mdm.negative_controls"


@pytest.mark.parametrize(
    "case",
    ST01_FIXTURE_DOC["cases"],
    ids=[case["id"] for case in ST01_FIXTURE_DOC["cases"]],
)
def test_st01_fixture_case_matches_collector_contract(case: dict[str, Any]) -> None:
    scope = _build_scope(ST01_FIXTURE_DOC["base_scope"], case)
    record = mdm.parse_inventory_response(case["response"], scope)

    expected = case["expected"]
    for attr_name, getter in EXPECTED_ATTRS.items():
        assert getter(record) == expected[attr_name], (case["id"], attr_name)

    _assert_source_scoped_record_invariants(record, scope, case["id"])

    # Deterministic source_record_id across repeated parses
    assert record.source_record_id == mdm.parse_inventory_response(
        copy.deepcopy(case["response"]), scope
    ).source_record_id

    if record.status in {
        mdm.STATUS_DENIED,
        mdm.STATUS_UNSUPPORTED,
        mdm.STATUS_DEFERRED,
        mdm.STATUS_MALFORMED,
    }:
        assert record.device_information == {}
        assert record.installed_applications == ()
        assert record.security_info == {}


@pytest.mark.parametrize(
    "case",
    PARENT_FIXTURE_DOC["cases"],
    ids=[case["id"] for case in PARENT_FIXTURE_DOC["cases"]],
)
def test_parent_fixture_case_matches_collector_contract(case: dict[str, Any]) -> None:
    scope = _build_scope(PARENT_FIXTURE_DOC["base_scope"], case)
    record = mdm.parse_inventory_response(case["response"], scope)

    expected = case["expected"]
    for attr_name, getter in EXPECTED_ATTRS.items():
        assert getter(record) == expected[attr_name], (case["id"], attr_name)

    _assert_source_scoped_record_invariants(record, scope, case["id"])


def test_pagination_chain_preserves_scope_and_terminal_empty_page() -> None:
    by_id = {case["id"]: case for case in ST01_FIXTURE_DOC["cases"]}
    base = ST01_FIXTURE_DOC["base_scope"]

    p0 = mdm.parse_inventory_response(
        by_id["supervised-installed-applications-page-0"]["response"],
        _build_scope(base, by_id["supervised-installed-applications-page-0"]),
    )
    p1 = mdm.parse_inventory_response(
        by_id["supervised-installed-applications-page-1"]["response"],
        _build_scope(base, by_id["supervised-installed-applications-page-1"]),
    )
    p2 = mdm.parse_inventory_response(
        by_id["supervised-installed-applications-last-page"]["response"],
        _build_scope(base, by_id["supervised-installed-applications-last-page"]),
    )

    assert (p0.scope.pagination.page_index, p0.scope.pagination.next_token) == (
        0,
        "EXAMPLE-PAGE-TOKEN-1",
    )
    assert (p1.scope.pagination.page_index, p1.scope.pagination.next_token) == (
        1,
        "EXAMPLE-PAGE-TOKEN-2",
    )
    assert (p2.scope.pagination.page_index, p2.scope.pagination.next_token) == (2, None)
    assert p2.status == mdm.STATUS_COMPLETE
    assert p2.partial_reasons == ()
    assert p2.installed_applications == ()
    assert p0.source_record_id != p1.source_record_id != p2.source_record_id


# --- 3. Explicit unknown / denied / deferred / partial separation ----------


def test_explicit_unknown_vs_denied_separation_and_no_inference() -> None:
    base = ST01_FIXTURE_DOC["base_scope"]
    by_id = {case["id"]: case for case in ST01_FIXTURE_DOC["cases"]}

    # 1. Unknown enrollment mode -> unsupported (never denied, never complete)
    unknown_enroll = mdm.parse_inventory_response(
        by_id["unsupported-unknown-enrollment"]["response"],
        _build_scope(base, by_id["unsupported-unknown-enrollment"]),
    )
    assert unknown_enroll.status == mdm.STATUS_UNSUPPORTED
    assert unknown_enroll.status != mdm.STATUS_DENIED
    assert unknown_enroll.partial_reasons == (mdm.REASON_UNSUPPORTED_ENROLLMENT,)
    assert unknown_enroll.enrollment_identifiers == {}
    assert unknown_enroll.device_information == {}

    # 2. Unknown or device-control command -> unsupported (never denied)
    unknown_cmd_scope = mdm.QueryScope(command="UnknownCustomMdmCommand", **base)
    unknown_cmd = mdm.parse_inventory_response(
        {"Status": "Acknowledged", "UDID": "EXAMPLE-UDID-MACOS-0001"},
        unknown_cmd_scope,
    )
    assert unknown_cmd.status == mdm.STATUS_UNSUPPORTED
    assert unknown_cmd.status != mdm.STATUS_DENIED
    assert unknown_cmd.partial_reasons == (mdm.REASON_DEVICE_CONTROL,)
    assert unknown_cmd.enrollment_identifiers == {}

    # 3. Unknown response Status -> malformed (never denied, never complete)
    unknown_status = mdm.parse_inventory_response(
        by_id["malformed-unknown-status"]["response"],
        _build_scope(base, by_id["malformed-unknown-status"]),
    )
    assert unknown_status.status == mdm.STATUS_MALFORMED
    assert unknown_status.status != mdm.STATUS_DENIED
    assert unknown_status.partial_reasons == (mdm.REASON_UNKNOWN_STATUS,)

    # 4. Denied cases -> explicit denied status, distinct from unsupported/malformed
    for denied_id, expected_reason in (
        ("denied-error-chain", mdm.REASON_ERROR_CHAIN),
        ("denied-error-without-chain", mdm.REASON_ERROR_STATUS),
        ("byod-installed-applications-not-managed-only", mdm.REASON_MANAGED_APPS_ONLY),
        ("byod-installed-applications-managed-null", mdm.REASON_MANAGED_APPS_ONLY),
    ):
        denied_rec = mdm.parse_inventory_response(
            by_id[denied_id]["response"],
            _build_scope(base, by_id[denied_id]),
        )
        assert denied_rec.status == mdm.STATUS_DENIED, denied_id
        assert denied_rec.status != mdm.STATUS_UNSUPPORTED, denied_id
        assert denied_rec.partial_reasons == (expected_reason,), denied_id
        assert denied_rec.device_information == {}, denied_id
        assert denied_rec.installed_applications == (), denied_id
        assert denied_rec.security_info == {}, denied_id

    # 5. BYOD partial DeviceInformation never fabricates withheld identifiers
    byod_limited = mdm.parse_inventory_response(
        by_id["byod-ipados-device-information-limited"]["response"],
        _build_scope(base, by_id["byod-ipados-device-information-limited"]),
    )
    assert byod_limited.status == mdm.STATUS_PARTIAL
    assert byod_limited.partial_reasons == (mdm.REASON_HARDWARE_WITHHELD,)
    for hw_field in policy.DEVICE_INFORMATION_USER_DATA:
        assert hw_field not in byod_limited.device_information


# --- 4. Privacy boundaries, redaction, and catalog isolation ---------------


def test_redaction_strips_sensitive_values_and_retains_names_only() -> None:
    base = ST01_FIXTURE_DOC["base_scope"]
    by_id = {case["id"]: case for case in ST01_FIXTURE_DOC["cases"]}

    sec = mdm.parse_inventory_response(
        by_id["supervised-security-info"]["response"],
        _build_scope(base, by_id["supervised-security-info"]),
    )
    assert "FDE_PersonalRecoveryKeyCMS" in sec.redacted_fields
    assert "BootstrapTokenRequiredForSoftwareUpdate" in sec.redacted_fields
    assert "EXAMPLE-RECOVERY-KEY-VALUE-NEVER-RETAINED" not in json.dumps(sec.to_dict())

    byod_leak = mdm.parse_inventory_response(
        by_id["byod-unexpected-hardware-identifiers"]["response"],
        _build_scope(base, by_id["byod-unexpected-hardware-identifiers"]),
    )
    assert set(policy.DEVICE_INFORMATION_USER_DATA) <= set(byod_leak.redacted_fields)
    assert mdm.REASON_UNEXPECTED_HARDWARE in byod_leak.partial_reasons
    serialized = json.dumps(byod_leak.to_dict())
    for leaked in (
        "EXAMPLE-SERIAL-BYOD-0001",
        "EXAMPLE-UDID-BYOD-0001",
        "EXAMPLE-IMEI-BYOD-0001",
        "EXAMPLE-MEID-BYOD-0001",
        "02:00:00:00:00:05",
        "02:00:00:00:00:06",
        "02:00:00:00:00:07",
    ):
        assert leaked not in serialized


def test_catalog_projection_and_admission_isolation() -> None:
    forbidden = ST01_NEGATIVE_CONTROLS["catalog_admission_controls"][
        "forbidden_in_catalog_projection"
    ]
    for doc in (ST01_FIXTURE_DOC, PARENT_FIXTURE_DOC):
        for case in doc["cases"]:
            scope = _build_scope(doc["base_scope"], case)
            record = mdm.parse_inventory_response(case["response"], scope)
            projection = mdm.catalog_projection(record)
            serialized = json.dumps(projection)
            for token in forbidden:
                assert token not in serialized, (case["id"], token)

    for field in ST01_NEGATIVE_CONTROLS["catalog_admission_controls"][
        "user_data_only_fields"
    ]:
        assert policy.catalog_admission(f"record.{field}") == "user_data_only", field
    for field in ST01_NEGATIVE_CONTROLS["catalog_admission_controls"][
        "catalog_safe_fields"
    ]:
        assert policy.catalog_admission(f"record.{field}") == "catalog_safe", field

    # Defensive guard: catalog_projection drops unprojected unit identifiers even if present
    scope = mdm.QueryScope(
        command="DeviceInformation", **ST01_FIXTURE_DOC["base_scope"]
    )
    tampered = mdm.ParsedInventory(
        scope=scope,
        status=mdm.STATUS_COMPLETE,
        partial_reasons=(),
        device_information={
            "ModelName": "Mac14,7",
            "SerialNumber": "EXAMPLE-SERIAL-TAMPERED",
            "UDID": "EXAMPLE-UDID-TAMPERED",
        },
        installed_applications=(),
        security_info={},
        enrollment_identifiers={"UDID": "EXAMPLE-UDID-TAMPERED"},
        errors=(),
        redacted_fields=(),
        user_data_fields=(),
        source_record_id="apple-mdm:DeviceInformation:0000000000000000",
    )
    tampered_proj = mdm.catalog_projection(tampered)
    assert tampered_proj["hardware_catalog"] == {"ModelName": "Mac14,7"}
    assert "EXAMPLE-SERIAL-TAMPERED" not in json.dumps(tampered_proj)
    assert "EXAMPLE-UDID-TAMPERED" not in json.dumps(tampered_proj)
    assert mdm._user_data_paths({"hardware_catalog": {"SerialNumber": "EXAMPLE-SERIAL"}}) == [
        "hardware_catalog.SerialNumber"
    ]


def test_error_chain_sanitization_and_application_limit_boundaries() -> None:
    base = ST01_FIXTURE_DOC["base_scope"]
    scope = mdm.QueryScope(command="DeviceInformation", **base)
    overlong = "line1\n\t" + ("x" * (policy.MAX_ERROR_DESCRIPTION + 50))
    err_rec = mdm.parse_inventory_response(
        {
            "Status": "Error",
            "UDID": "EXAMPLE-UDID-MACOS-0001",
            "ErrorChain": [
                "non-dict-ignored",
                {
                    "ErrorCode": True,  # bool must normalize to None
                    "ErrorDomain": "  EXAMPLE   Domain  ",
                    "USEnglishDescription": overlong,
                },
            ],
        },
        scope,
    )
    assert err_rec.status == mdm.STATUS_DENIED
    assert err_rec.partial_reasons == (mdm.REASON_ERROR_CHAIN,)
    assert len(err_rec.errors) == 1
    assert err_rec.errors[0]["error_code"] is None
    assert err_rec.errors[0]["error_domain"] == "EXAMPLE Domain"
    assert len(err_rec.errors[0]["description"]) == policy.MAX_ERROR_DESCRIPTION

    # MAX_APPLICATIONS truncation emits application_limit partial reason
    app_scope = mdm.QueryScope(command="InstalledApplicationList", **base)
    many_apps = [
        {"Identifier": f"com.example.app.{i}", "Name": f"App {i}"}
        for i in range(policy.MAX_APPLICATIONS + 3)
    ]
    capped = mdm.parse_inventory_response(
        {
            "Status": "Acknowledged",
            "UDID": "EXAMPLE-UDID-MACOS-0001",
            "InstalledApplicationList": many_apps,
        },
        app_scope,
    )
    assert capped.status == mdm.STATUS_PARTIAL
    assert capped.partial_reasons == (mdm.REASON_APPLICATION_LIMIT,)
    assert len(capped.installed_applications) == policy.MAX_APPLICATIONS


# --- 5. All ST01 negative controls and boundary validation -----------------


@pytest.mark.parametrize(
    "case",
    ST01_NEGATIVE_CONTROLS["invalid_scopes"],
    ids=[case["id"] for case in ST01_NEGATIVE_CONTROLS["invalid_scopes"]],
)
def test_negative_control_invalid_scope_fails_closed(case: dict[str, Any]) -> None:
    data = {**ST01_FIXTURE_DOC["base_scope"], **case["override"]}
    command = data.pop("command", "DeviceInformation")
    with pytest.raises(mdm.MdmContractError) as exc_info:
        if isinstance(data.get("pagination"), dict):
            data["pagination"] = mdm.Pagination(**data["pagination"])
        mdm.QueryScope(command=command, **data)
    assert case["expected_error"] in str(exc_info.value)


@pytest.mark.parametrize(
    "case",
    ST01_NEGATIVE_CONTROLS["invalid_fixtures"],
    ids=[case["id"] for case in ST01_NEGATIVE_CONTROLS["invalid_fixtures"]],
)
def test_negative_control_invalid_fixture_fails_closed(case: dict[str, Any]) -> None:
    mutated = _apply_mutation(ST01_FIXTURE_DOC, case["mutation"])
    with pytest.raises(mdm.MdmContractError) as exc_info:
        mdm.validate_fixture(mutated)
    assert case["expected_error"] in str(exc_info.value)


@pytest.mark.parametrize("command", ST01_NEGATIVE_CONTROLS["refused_commands"])
def test_negative_control_device_control_command_refused(command: str) -> None:
    assert policy.classify_command(command) == "refused"
    if command:
        scope = mdm.QueryScope(command=command, **ST01_FIXTURE_DOC["base_scope"])
        record = mdm.parse_inventory_response(
            {"Status": "Acknowledged", "UDID": "EXAMPLE-UDID-MACOS-0001"},
            scope,
        )
        assert record.status == mdm.STATUS_UNSUPPORTED
        assert record.partial_reasons == (mdm.REASON_DEVICE_CONTROL,)
        assert record.enrollment_identifiers == {}
        assert record.device_information == {}
        assert record.installed_applications == ()
        assert record.security_info == {}
        assert record.to_dict()["zero_device_control_commands"] is True


def test_boundary_errors_for_invalid_inputs_and_malformed_files() -> None:
    with pytest.raises(mdm.MdmContractError, match="scope must be a QueryScope"):
        mdm.parse_inventory_response({}, "not-a-scope")  # type: ignore[arg-type]

    with pytest.raises(mdm.MdmContractError, match="inventory must be a ParsedInventory"):
        mdm.catalog_projection({})  # type: ignore[arg-type]

    with pytest.raises(ValueError, match="field_path"):
        policy.catalog_admission("")

    with tempfile.TemporaryDirectory() as tmpdir:
        bad_json = Path(tmpdir) / "bad.json"
        bad_json.write_text("{not-json", encoding="utf-8")
        with pytest.raises(mdm.MdmContractError, match="invalid JSON"):
            mdm.load_fixture(bad_json)
        with pytest.raises(mdm.MdmContractError, match="cannot read fixture"):
            mdm.load_fixture(Path(tmpdir) / "missing.json")


# --- 6. Scoped verification report & explicit unexercised capabilities -----


def test_scoped_verification_report_and_unexercised_capabilities() -> None:
    report = build_contract_verification_report()
    assert report["work_item"] == "UAD-E11-WP07-T01-ST02"
    assert report["issue"] == 800
    assert report["parent_issue"] == 778
    assert report["sibling_fixture_issue"] == 799
    assert report["schema_version"] == mdm.SCHEMA_VERSION
    assert report["invariant"] == INVARIANT_STATEMENT
    assert report["offline_only"] is True
    assert report["live_network_used"] is False
    assert report["zero_device_control_commands"] is True
    assert report["unknown_denied_separated"] is True
    assert report["approved_commands"] == [
        "DeviceInformation",
        "InstalledApplicationList",
        "SecurityInfo",
    ]
    assert report["exercised"] == {
        "st01_cases": 28,
        "parent_cases": 19,
        "invalid_scopes": 14,
        "invalid_fixtures": 13,
        "refused_commands": 13,
    }

    deferred_section = _extract_section(
        CONTRACT_DOC, "12. Deferred and unexercised"
    ).lower()
    unexercised = report["unexercised_capabilities"]
    assert len(unexercised) >= 5
    for item in unexercised:
        assert item["id"]
        assert item["capability"]
        assert item["reason"]
        assert item["contract_section_12_keyword"] in deferred_section
