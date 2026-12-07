"""Offline contract verification suite for UAD-E11-WP08-T01-ST02 (#802).

Verifies the Apple supervised enrollment capability qualification contract
(``docs/architecture/contracts/e11-08-apple-supervised.md``) and parent
collector implementation (``collectors/apple/supervised/e11_wp08_apple_supervised.py``
and ``collectors/apple/supervised/e11_wp08_supervised_policy.py``, #779) against
the sibling ST01 synthetic fixtures under
``tests/fixtures/uad/e11/apple/supervised/`` (#801) and the parent fixture file
``collectors/apple/supervised/fixtures.json``.

Package-specific invariant:
    Authoritative permission record selects supervised-only fields when
    enrollment proves it; unknown supervision fails closed.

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
SUP_DIR = ROOT / "collectors" / "apple" / "supervised"
POLICY_PATH = SUP_DIR / "e11_wp08_supervised_policy.py"
COLLECTOR_PATH = SUP_DIR / "e11_wp08_apple_supervised.py"
PARENT_FIXTURES_PATH = SUP_DIR / "fixtures.json"

ST01_FIXTURE_DIR = ROOT / "tests" / "fixtures" / "uad" / "e11" / "apple" / "supervised"
ST01_FIXTURES_PATH = ST01_FIXTURE_DIR / "fixtures.json"
ST01_NEGATIVE_CONTROLS_PATH = ST01_FIXTURE_DIR / "negative-controls.json"

CONTRACT_DOC_PATH = (
    ROOT / "docs" / "architecture" / "contracts" / "e11-08-apple-supervised.md"
)
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"
OBSERVATION_SCHEMA_PATH = ROOT / "schemas" / "observations" / "v1.json"
PLATFORM_MATRIX_PATH = ROOT / "project" / "platform-matrix.yaml"

INVARIANT_STATEMENT = (
    "Authoritative permission record selects supervised-only fields when "
    "enrollment proves it; unknown supervision fails closed."
)

# Explicit record of capabilities intentionally not exercised in this offline
# contract verification suite (aligned with e11-08-apple-supervised.md).
UNEXERCISED_CAPABILITIES: tuple[dict[str, str], ...] = (
    {
        "id": "live-apns-apple-mdm-lab",
        "capability": "Live APNs push certificates and Apple MDM enrollment lab verification (F3-approved-native receipt)",
        "reason": "Offline contract verification consumes recorded synthetic JSON payloads only; live APNs/MDM I/O is blocked.",
        "contract_reference": "Section 8: Live APNs / Apple MDM enrollment lab verification",
        "doc_keyword": "live apns",
    },
    {
        "id": "live-mdm-server-and-real-devices",
        "capability": "Live MDM server connection and real enrolled device records",
        "reason": "All payloads are synthetic with EXAMPLE-*/SYNTH-* placeholders and 02:00:00:* MACs.",
        "contract_reference": "Section 6: No live MDM server, APNs push certificate, or real device record",
        "doc_keyword": "live mdm server",
    },
    {
        "id": "platform-matrix-hardware-replay",
        "capability": "Approved hardware verification across macOS Intel, macOS Apple Silicon, iPhone, and iPad",
        "reason": "project/platform-matrix.yaml marks all Apple platforms not-yet-verified with evidence: null.",
        "contract_reference": "Section 2: platform-matrix.yaml remains not-yet-verified",
        "doc_keyword": "not-yet-verified",
    },
    {
        "id": "non-project-apple-platforms",
        "capability": "tvOS, watchOS, visionOS, and mac_catalyst device supervision replay",
        "reason": "Non-project Apple platforms fail closed with outside_project_platform_matrix without executing live inventory.",
        "contract_reference": "Section 2: Non-project Apple platforms fail closed",
        "doc_keyword": "outside_project_platform_matrix",
    },
    {
        "id": "live-postgresql-three-collections-persistence",
        "capability": "Live PostgreSQL persistence across user_data, hardware_catalog, and software_catalog schemas",
        "reason": "Collector emits in-memory SupervisedEvaluationRecord and catalog_projection() dicts without database I/O.",
        "contract_reference": "Section 1 & Section 6: Three-collections boundary verified in-memory only",
        "doc_keyword": "user_data",
    },
)

STDLIB_MODULES_ALLOWED = frozenset(
    {
        "__future__",
        "collections.abc",
        "dataclasses",
        "datetime",
        "e11_wp08_supervised_policy",
        "hashlib",
        "importlib.util",
        "json",
        "pathlib",
        "re",
        "sys",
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
    "supervised_fields_allowed": lambda record: record.qualification.supervised_fields_allowed,
    "selected_fields": lambda record: list(record.qualification.selected_fields),
    "excluded_supervised_fields": lambda record: list(
        record.qualification.excluded_supervised_fields
    ),
    "unsupported_for_os_fields": lambda record: dict(
        record.qualification.unsupported_for_os_fields
    ),
    "partial_reasons": lambda record: list(record.partial_reasons),
    "retained_payload_fields": lambda record: list(record.retained_payload_fields),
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


policy = _load_module("uad_e11_wp08_st02_supervised_policy", POLICY_PATH)
sup = _load_module(
    "uad_e11_wp08_st02_apple_supervised",
    COLLECTOR_PATH,
    temp_aliases={"e11_wp08_supervised_policy": policy},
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
ST01_REVOCATION_CASES: list[dict[str, Any]] = [
    case for case in ST01_FIXTURE_DOC["cases"] if "revocation_step" in case
]
PARENT_REVOCATION_CASES: list[dict[str, Any]] = [
    case for case in PARENT_FIXTURE_DOC["cases"] if "revocation_step" in case
]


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


def _build_perm(doc: dict[str, Any], case: dict[str, Any]) -> Any:
    return sup.PermissionRecord(**{**doc["base_permission"], **case["permission"]})


def _build_query(doc: dict[str, Any], case: dict[str, Any]) -> Any:
    return sup.QueryContext(**{**doc["base_query"], **case["query"]})


def _apply_mutation(document: dict[str, Any], mutation: dict[str, Any]) -> dict[str, Any]:
    mutated = copy.deepcopy(document)
    op = mutation["op"]
    if op == "set_top":
        mutated[mutation["key"]] = mutation["value"]
    elif op == "set_meta":
        mutated["apple_supervised"][mutation["key"]] = mutation["value"]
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


def _assert_evaluation_record_invariants(
    record: Any, perm: Any, query: Any, case_id: str
) -> dict[str, Any]:
    dumped = record.to_dict()
    assert dumped["source"] == sup.SOURCE, case_id
    assert dumped["collection"] == "user_data", case_id
    assert dumped["platform_matrix_status"] == "not-yet-verified", case_id
    assert dumped["zero_device_control_commands"] is True, case_id
    assert dumped["passive_discovery_only"] is True, case_id
    assert dumped["compute_opt_in_granted"] is False, case_id
    assert dumped["status"] in sup.STATUSES, case_id

    max_len = OBSERVATION_SCHEMA["properties"]["source_record_id"]["maxLength"]
    assert dumped["source_record_id"].startswith(
        f"apple-supervised:{query.command}:"
    ), case_id
    assert 1 <= len(dumped["source_record_id"]) <= max_len, case_id

    assert dumped["permission_record"] == perm.to_dict(), case_id
    assert dumped["query_context"] == query.to_dict(), case_id
    assert _UUID_LOWER_RX.fullmatch(dumped["permission_record"]["tenant_id"]), case_id
    assert _UUID_LOWER_RX.fullmatch(dumped["permission_record"]["device_id"]), case_id
    assert _UUID_LOWER_RX.fullmatch(dumped["query_context"]["tenant_id"]), case_id
    assert _UUID_LOWER_RX.fullmatch(dumped["query_context"]["device_id"]), case_id
    assert _UTC_Z_RX.fullmatch(dumped["query_context"]["queried_at"]), case_id

    if dumped["status"] == sup.STATUS_COMPLETE:
        assert dumped["partial_reasons"] == [], case_id
    else:
        assert len(dumped["partial_reasons"]) >= 1, case_id

    assert "permission_record.permission_record_id" in dumped["user_data_fields"], case_id
    assert "query_context.tenant_id" in dumped["user_data_fields"], case_id
    assert "query_context.device_id" in dumped["user_data_fields"], case_id

    if dumped["status"] in {
        sup.STATUS_DENIED,
        sup.STATUS_UNSUPPORTED,
        sup.STATUS_DEFERRED,
        sup.STATUS_MALFORMED,
    }:
        assert dumped["device_information"] == {}, case_id
        assert dumped["installed_applications"] == [], case_id
        assert dumped["security_info"] == {}, case_id
    if dumped["status"] in {sup.STATUS_DENIED, sup.STATUS_UNSUPPORTED}:
        assert dumped["enrollment_identifiers"] == {}, case_id
        assert dumped["supervised_fields_allowed"] is False or dumped["status"] in {
            sup.STATUS_DENIED,
            sup.STATUS_UNSUPPORTED,
        }
        if dumped["qualification"]["disposition"] != sup.QUALIFICATION_AUTHORIZED:
            assert dumped["supervised_fields_allowed"] is False, case_id
            assert dumped["selected_fields"] == [], case_id

    return dumped


def build_contract_verification_report() -> dict[str, Any]:
    """Build deterministic scoped verification report for UAD-E11-WP08-T01-ST02."""
    return {
        "work_item": "UAD-E11-WP08-T01-ST02",
        "issue": 802,
        "parent_issue": 779,
        "sibling_fixture_issue": 801,
        "contract": "uad.e11.apple.supervised",
        "schema_version": sup.SCHEMA_VERSION,
        "invariant": INVARIANT_STATEMENT,
        "approved_commands": list(policy.INVENTORY_COMMANDS),
        "project_platforms": sorted(policy.PROJECT_PLATFORMS),
        "enrollment_modes": sorted(policy.ENROLLMENT_MODES),
        "exercised": {
            "st01_cases": len(ST01_FIXTURE_DOC["cases"]),
            "parent_cases": len(PARENT_FIXTURE_DOC["cases"]),
            "st01_revocation_cases": len(ST01_REVOCATION_CASES),
            "invalid_permissions": len(ST01_NEGATIVE_CONTROLS["invalid_permissions"]),
            "invalid_queries": len(ST01_NEGATIVE_CONTROLS["invalid_queries"]),
            "invalid_fixtures": len(ST01_NEGATIVE_CONTROLS["invalid_fixtures"]),
            "refused_commands": len(ST01_NEGATIVE_CONTROLS["refused_commands"]),
            "scope_and_context_mismatches": len(
                ST01_NEGATIVE_CONTROLS["scope_and_context_mismatches"]
            ),
            "malformed_and_error_responses": len(
                ST01_NEGATIVE_CONTROLS["malformed_and_error_responses"]
            ),
        },
        "offline_only": True,
        "live_network_used": False,
        "zero_device_control_commands": True,
        "unknown_denied_separated": True,
        "unexercised_capabilities": [dict(item) for item in UNEXERCISED_CAPABILITIES],
    }


# --- 1. Module loading, offline AST safety, and doc/matrix alignment -------


def test_per_wp_sys_modules_registration_and_policy_binding() -> None:
    assert sys.modules["uad_e11_wp08_st02_supervised_policy"] is policy
    assert sys.modules["uad_e11_wp08_st02_apple_supervised"] is sup
    assert sup.policy is policy
    assert policy.__file__ == str(POLICY_PATH)
    assert sup.__file__ == str(COLLECTOR_PATH)


def test_collector_modules_are_stdlib_only_and_free_of_io_or_control_dispatch() -> None:
    for path in (POLICY_PATH, COLLECTOR_PATH):
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    root_pkg = alias.name.split(".", 1)[0]
                    assert root_pkg not in FORBIDDEN_RUNTIME_IMPORTS, (
                        path.name,
                        alias.name,
                    )
                    assert alias.name in STDLIB_MODULES_ALLOWED, (path.name, alias.name)
            elif isinstance(node, ast.ImportFrom):
                assert node.module is not None
                root_pkg = node.module.split(".", 1)[0]
                assert root_pkg not in FORBIDDEN_RUNTIME_IMPORTS, (
                    path.name,
                    node.module,
                )
                assert node.module in STDLIB_MODULES_ALLOWED, (path.name, node.module)

    assert policy.INVENTORY_COMMANDS == (
        "DeviceInformation",
        "InstalledApplicationList",
        "SecurityInfo",
    )


def test_contract_doc_and_platform_matrix_alignment() -> None:
    assert "UAD-E11-WP08-T01" in CONTRACT_DOC
    assert "#779" in CONTRACT_DOC
    assert "#801" in CONTRACT_DOC
    assert "#802" in CONTRACT_DOC

    parent_fixture = sup.load_fixture(PARENT_FIXTURES_PATH)
    assert _extract_marked_block(CONTRACT_DOC, "PERMISSION DISPOSITION TABLE") == (
        policy.render_permission_disposition_table()
    )
    assert _extract_marked_block(CONTRACT_DOC, "CAPABILITY MATRIX TABLE") == (
        policy.render_capability_matrix_table()
    )
    assert _extract_marked_block(CONTRACT_DOC, "CASE TABLE") == (
        sup.render_case_table(parent_fixture)
    )

    assert "## 1. User Data Collection" in THREE_COLLECTIONS_DOC
    assert "## 2. Universal Hardware Catalog" in THREE_COLLECTIONS_DOC
    assert "## 3. Universal Software Catalog" in THREE_COLLECTIONS_DOC

    by_platform = {entry["platform"]: entry for entry in PLATFORM_MATRIX["platforms"]}
    for name in ("macOS Intel", "macOS Apple Silicon", "iPhone", "iPad"):
        assert by_platform[name]["status"] == "not-yet-verified", name
        assert by_platform[name]["evidence"] is None, name


# --- 2. ST01 & parent fixture bundles and replay contract ------------------


def test_st01_and_parent_fixtures_are_synthetic_pinned_and_valid() -> None:
    st01 = sup.load_fixture(ST01_FIXTURES_PATH)
    parent = sup.load_fixture(PARENT_FIXTURES_PATH)
    for doc in (st01, parent):
        assert doc["synthetic"] is True
        meta = doc["apple_supervised"]
        assert meta["documentation_root"] == policy.APPLE_MDM_DOCUMENTATION_ROOT
        assert meta["supervision_guide"] == policy.SUPERVISION_DEPLOYMENT_GUIDE
        assert meta["read_at"] == policy.DOCUMENTATION_READ_AT
        assert set(meta["project_platforms"]) == policy.PROJECT_PLATFORMS
        assert meta["platform_matrix_status"] == "not-yet-verified"
        commands = {
            {**doc["base_query"], **case["query"]}["command"] for case in doc["cases"]
        }
        assert set(policy.INVENTORY_COMMANDS) <= commands
        tags = {tag for case in doc["cases"] for tag in case["tags"]}
        assert sup.REQUIRED_TAGS <= tags

    st01_tags = {tag for case in st01["cases"] for tag in case["tags"]}
    assert {
        "byod",
        "device_unsupervised",
        "contradiction",
        "expired",
        "denied",
        "unsupported",
        "redacted",
        "deferred",
        "partial",
        "malformed",
    } <= st01_tags

    raw_text = ST01_FIXTURES_PATH.read_text(encoding="utf-8")
    macs = re.findall(r"\b(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}\b", raw_text)
    assert macs
    assert all(mac.startswith("02:00:00:") for mac in macs), macs
    assert ".example.invalid" in raw_text

    assert ST01_NEGATIVE_CONTROLS["synthetic"] is True
    assert ST01_NEGATIVE_CONTROLS["contains_real_pii_or_serials"] is False
    assert (
        ST01_NEGATIVE_CONTROLS["contract"]
        == "uad.e11.apple.supervised.negative_controls"
    )


@pytest.mark.parametrize(
    "case",
    ST01_FIXTURE_DOC["cases"],
    ids=[case["id"] for case in ST01_FIXTURE_DOC["cases"]],
)
def test_st01_fixture_case_matches_collector_contract(case: dict[str, Any]) -> None:
    perm = _build_perm(ST01_FIXTURE_DOC, case)
    query = _build_query(ST01_FIXTURE_DOC, case)
    record = sup.evaluate_supervised_response(perm, query, case["response"])

    expected = case["expected"]
    for attr_name, getter in EXPECTED_ATTRS.items():
        assert getter(record) == expected[attr_name], (case["id"], attr_name)

    _assert_evaluation_record_invariants(record, perm, query, case["id"])

    assert (
        record.source_record_id
        == sup.evaluate_supervised_response(
            perm, query, copy.deepcopy(case["response"])
        ).source_record_id
    )


@pytest.mark.parametrize(
    "case",
    PARENT_FIXTURE_DOC["cases"],
    ids=[case["id"] for case in PARENT_FIXTURE_DOC["cases"]],
)
def test_parent_fixture_case_matches_collector_contract(case: dict[str, Any]) -> None:
    perm = _build_perm(PARENT_FIXTURE_DOC, case)
    query = _build_query(PARENT_FIXTURE_DOC, case)
    record = sup.evaluate_supervised_response(perm, query, case["response"])

    expected = case["expected"]
    for attr_name, getter in EXPECTED_ATTRS.items():
        assert getter(record) == expected[attr_name], (case["id"], attr_name)

    _assert_evaluation_record_invariants(record, perm, query, case["id"])


# --- 3. Package-specific invariant, revocation, and unknown/denied split ----


def test_proven_supervision_selects_supervised_only_fields_by_exact_os() -> None:
    by_id = {case["id"]: case for case in ST01_FIXTURE_DOC["cases"]}

    ios_case = by_id["supervised-ios-device-information"]
    ios_rec = sup.evaluate_supervised_response(
        _build_perm(ST01_FIXTURE_DOC, ios_case),
        _build_query(ST01_FIXTURE_DOC, ios_case),
        ios_case["response"],
    )
    assert ios_rec.status == sup.STATUS_COMPLETE
    assert ios_rec.qualification.disposition == sup.QUALIFICATION_AUTHORIZED
    assert ios_rec.qualification.supervised_fields_allowed is True
    for field in (
        "IsActivationLockEnabled",
        "IsActivationLockSupported",
        "IsMDMLostModeEnabled",
        "IsDeviceLocatorServiceEnabled",
    ):
        assert field in ios_rec.qualification.selected_fields
        assert field in ios_rec.device_information
    assert (
        ios_rec.qualification.unsupported_for_os_fields["IsMultiUser"]
        == "unsupported_on_os"
    )

    ipad_case = by_id["supervised-ipados-shared-ipad-device-information"]
    ipad_rec = sup.evaluate_supervised_response(
        _build_perm(ST01_FIXTURE_DOC, ipad_case),
        _build_query(ST01_FIXTURE_DOC, ipad_case),
        ipad_case["response"],
    )
    assert ipad_rec.status == sup.STATUS_COMPLETE
    assert ipad_rec.device_information["IsMultiUser"] is True
    assert ipad_rec.device_information["EthernetMAC"] == "02:00:00:08:02:03"

    mac_sec_case = by_id["supervised-macos-security-info"]
    mac_sec_rec = sup.evaluate_supervised_response(
        _build_perm(ST01_FIXTURE_DOC, mac_sec_case),
        _build_query(ST01_FIXTURE_DOC, mac_sec_case),
        mac_sec_case["response"],
    )
    assert mac_sec_rec.status == sup.STATUS_COMPLETE
    assert mac_sec_rec.security_info["RemoteDesktopEnabled"] is False
    assert (
        mac_sec_rec.qualification.unsupported_for_os_fields["HardwareEncryptionCaps"]
        == "unsupported_on_os"
    )

    # Exact OS boundary: iPadOS 9.2 excludes IsMultiUser, iPadOS 9.3 includes it.
    base_perm = ST01_FIXTURE_DOC["base_permission"]
    base_query = ST01_FIXTURE_DOC["base_query"]
    q_9_2 = sup.QueryContext(**{**base_query, "platform": "ipados", "os_version": "9.2"})
    p_9_2 = sup.PermissionRecord(
        **{**base_perm, "platform": "ipados", "os_version": "9.2"}
    )
    qual_9_2 = sup.qualify_capabilities(p_9_2, q_9_2)
    assert "IsMultiUser" not in qual_9_2.selected_fields
    assert (
        qual_9_2.unsupported_for_os_fields["IsMultiUser"]
        == "os_version_below_field_minimum"
    )

    q_9_3 = sup.QueryContext(**{**base_query, "platform": "ipados", "os_version": "9.3"})
    p_9_3 = sup.PermissionRecord(
        **{**base_perm, "platform": "ipados", "os_version": "9.3"}
    )
    qual_9_3 = sup.qualify_capabilities(p_9_3, q_9_3)
    assert "IsMultiUser" in qual_9_3.selected_fields


def test_explicit_unknown_vs_denied_separation_and_fail_closed() -> None:
    by_id = {case["id"]: case for case in ST01_FIXTURE_DOC["cases"]}

    # Unknown and unmanaged supervision fail closed as 'unsupported' (never 'denied').
    for unsupported_id, expected_reason in (
        ("unknown-supervision-fails-closed", sup.REASON_UNKNOWN_SUPERVISION),
        ("unmanaged-ios-fails-closed", sup.REASON_UNMANAGED_DEVICE),
        ("unsupported-non-project-os-tvos", sup.REASON_OUTSIDE_PROJECT_MATRIX),
    ):
        case = by_id[unsupported_id]
        perm = _build_perm(ST01_FIXTURE_DOC, case)
        query = _build_query(ST01_FIXTURE_DOC, case)
        qual = sup.qualify_capabilities(perm, query)
        rec = sup.evaluate_supervised_response(perm, query, case["response"])
        assert qual.disposition == sup.QUALIFICATION_UNSUPPORTED, unsupported_id
        assert rec.status == sup.STATUS_UNSUPPORTED, unsupported_id
        assert rec.status != sup.STATUS_DENIED, unsupported_id
        assert rec.qualification.supervised_fields_allowed is False, unsupported_id
        assert rec.qualification.selected_fields == (), unsupported_id
        assert rec.partial_reasons == (expected_reason,), unsupported_id
        assert rec.device_information == {}, unsupported_id
        assert rec.enrollment_identifiers == {}, unsupported_id

    # Unverified, revoked, expired, contradiction, and unscoped BYOD fail closed as 'denied' (never 'unsupported').
    for denied_id, expected_reason in (
        ("unverified-supervised-ios-fails-closed", sup.REASON_UNVERIFIED_ENROLLMENT),
        ("revoked-supervised-ios-fails-closed", sup.REASON_ENROLLMENT_REVOKED),
        (
            "revoked-supervised-macos-security-info-fails-closed",
            sup.REASON_ENROLLMENT_REVOKED,
        ),
        ("expired-supervised-ios-fails-closed", sup.REASON_PERMISSION_EXPIRED),
        (
            "contradiction-supervised-payload-false-fails-closed",
            sup.REASON_SUPERVISION_CONTRADICTION,
        ),
        (
            "contradiction-unsupervised-payload-true-fails-closed",
            sup.REASON_SUPERVISION_CONTRADICTION,
        ),
        ("byod-ios-installed-apps-unscoped-denied", sup.REASON_MANAGED_APPS_ONLY),
    ):
        case = by_id[denied_id]
        perm = _build_perm(ST01_FIXTURE_DOC, case)
        query = _build_query(ST01_FIXTURE_DOC, case)
        rec = sup.evaluate_supervised_response(perm, query, case["response"])
        assert rec.status == sup.STATUS_DENIED, denied_id
        assert rec.status != sup.STATUS_UNSUPPORTED, denied_id
        assert rec.qualification.supervised_fields_allowed is False, denied_id
        assert rec.qualification.selected_fields == (), denied_id
        assert rec.partial_reasons == (expected_reason,), denied_id
        assert rec.device_information == {}, denied_id
        assert rec.installed_applications == (), denied_id
        assert rec.security_info == {}, denied_id
        assert rec.enrollment_identifiers == {}, denied_id

    # Exact timestamp boundary: queried_at == expires_at fails closed as permission_expired.
    perm_exp = sup.PermissionRecord(
        **{
            **ST01_FIXTURE_DOC["base_permission"],
            "expires_at": "2026-12-06T10:00:00Z",
        }
    )
    query_exp = sup.QueryContext(
        **{**ST01_FIXTURE_DOC["base_query"], "queried_at": "2026-12-06T10:00:00Z"}
    )
    qual_exp = sup.qualify_capabilities(perm_exp, query_exp)
    assert qual_exp.disposition == sup.QUALIFICATION_DENIED
    assert qual_exp.reasons == (sup.REASON_PERMISSION_EXPIRED,)


@pytest.mark.parametrize(
    ("doc", "case"),
    [(ST01_FIXTURE_DOC, c) for c in ST01_REVOCATION_CASES]
    + [(PARENT_FIXTURE_DOC, c) for c in PARENT_REVOCATION_CASES],
    ids=[f"st01:{c['id']}" for c in ST01_REVOCATION_CASES]
    + [f"parent:{c['id']}" for c in PARENT_REVOCATION_CASES],
)
def test_revocation_transition_terminates_supervised_selection(
    doc: dict[str, Any], case: dict[str, Any]
) -> None:
    step = case["revocation_step"]
    active_perm = sup.PermissionRecord(
        **{
            **doc["base_permission"],
            **case["permission"],
            **step["prior_active_permission"],
        }
    )
    query = _build_query(doc, case)
    response = case["response"]

    before = sup.evaluate_supervised_response(active_perm, query, response)
    assert before.status == sup.STATUS_COMPLETE
    assert before.qualification.supervised_fields_allowed is True

    revoked_perm = sup.revoke_permission(
        active_perm,
        revoked_at=step["revoked_at"],
        reason=step["reason"],
    )
    assert revoked_perm == _build_perm(doc, case)
    assert revoked_perm.permission_state == policy.PERMISSION_REVOKED
    assert revoked_perm.supervision_proven is False
    assert revoked_perm.supervision_proof == "revoked"

    after = sup.evaluate_supervised_response(revoked_perm, query, response)
    assert after.status == sup.STATUS_DENIED
    assert after.qualification.disposition == sup.QUALIFICATION_DENIED
    assert after.qualification.supervised_fields_allowed is False
    assert after.partial_reasons == (sup.REASON_ENROLLMENT_REVOKED,)
    assert after.device_information == {}
    assert after.security_info == {}
    assert after.installed_applications == ()
    assert after.enrollment_identifiers == {}


# --- 4. Privacy boundaries, secret redaction, and catalog isolation --------


def test_secret_redaction_and_three_collections_catalog_isolation() -> None:
    forbidden = ST01_NEGATIVE_CONTROLS["catalog_admission_controls"][
        "forbidden_in_catalog_projection"
    ]
    for doc in (ST01_FIXTURE_DOC, PARENT_FIXTURE_DOC):
        for case in doc["cases"]:
            perm = _build_perm(doc, case)
            query = _build_query(doc, case)
            record = sup.evaluate_supervised_response(perm, query, case["response"])

            serialized_record = json.dumps(record.to_dict())
            for secret_marker in (
                "EXAMPLE-PUSH-TOKEN-NEVER-RETAINED",
                "EXAMPLE-BYPASS-CODE-NEVER-RETAINED",
                "EXAMPLE-RECOVERY-KEY-NEVER-RETAINED",
                "EXAMPLE-BOOTSTRAP-TOKEN-NEVER-RETAINED",
            ):
                assert secret_marker not in serialized_record

            projection = sup.catalog_projection(record)
            serialized_projection = json.dumps(projection)
            for token in forbidden:
                assert token not in serialized_projection, (case["id"], token)

    controls = ST01_NEGATIVE_CONTROLS["catalog_admission_controls"]
    for field in controls["user_data_only_fields"]:
        assert policy.catalog_admission(f"record.{field}") == "user_data_only", field
    for field in controls["catalog_safe_fields"]:
        assert policy.catalog_admission(f"record.{field}") == "catalog_safe", field

    # Defensive guard: catalog_projection strips unprojected user_data fields if injected.
    by_id = {case["id"]: case for case in ST01_FIXTURE_DOC["cases"]}
    base_case = by_id["supervised-ios-device-information"]
    rec = sup.evaluate_supervised_response(
        _build_perm(ST01_FIXTURE_DOC, base_case),
        _build_query(ST01_FIXTURE_DOC, base_case),
        base_case["response"],
    )
    tampered = sup.SupervisedEvaluationRecord(
        **{
            **rec.__dict__,
            "device_information": {
                "ModelName": "iPhone17,1",
                "SerialNumber": "SYNTH-TAMPERED-SERIAL",
                "IsActivationLockEnabled": True,
            },
            "installed_applications": (
                {
                    "Identifier": "com.example.app",
                    "Name": "Example App",
                    "Version": "1.0.0",
                    "Source": "VPP",
                    "BundleSize": 100,
                    "IsAppClip": True,
                },
            ),
        }
    )
    proj = sup.catalog_projection(tampered)
    assert proj["hardware_catalog"] == {"ModelName": "iPhone17,1"}
    assert proj["software_catalog"]["applications"] == [
        {
            "Identifier": "com.example.app",
            "Name": "Example App",
            "Version": "1.0.0",
            "Source": "VPP",
        }
    ]
    assert "SYNTH-TAMPERED-SERIAL" not in json.dumps(proj)
    assert "IsActivationLockEnabled" not in json.dumps(proj)
    assert "IsAppClip" not in json.dumps(proj)


# --- 5. All ST01 negative controls, device-control refusal, and boundaries -


@pytest.mark.parametrize(
    "case",
    ST01_NEGATIVE_CONTROLS["invalid_permissions"],
    ids=[case["id"] for case in ST01_NEGATIVE_CONTROLS["invalid_permissions"]],
)
def test_negative_control_invalid_permission_fails_closed(case: dict[str, Any]) -> None:
    payload = {**ST01_FIXTURE_DOC["base_permission"], **case["override"]}
    with pytest.raises(sup.SupervisedContractError) as exc_info:
        sup.PermissionRecord(**payload)
    assert case["expected_error"] in str(exc_info.value)


@pytest.mark.parametrize(
    "case",
    ST01_NEGATIVE_CONTROLS["invalid_queries"],
    ids=[case["id"] for case in ST01_NEGATIVE_CONTROLS["invalid_queries"]],
)
def test_negative_control_invalid_query_fails_closed(case: dict[str, Any]) -> None:
    payload = {**ST01_FIXTURE_DOC["base_query"], **case["override"]}
    with pytest.raises(sup.SupervisedContractError) as exc_info:
        sup.QueryContext(**payload)
    assert case["expected_error"] in str(exc_info.value)


@pytest.mark.parametrize(
    "case",
    ST01_NEGATIVE_CONTROLS["invalid_fixtures"],
    ids=[case["id"] for case in ST01_NEGATIVE_CONTROLS["invalid_fixtures"]],
)
def test_negative_control_invalid_fixture_fails_closed(case: dict[str, Any]) -> None:
    mutated = _apply_mutation(ST01_FIXTURE_DOC, case["mutation"])
    with pytest.raises(sup.SupervisedContractError) as exc_info:
        sup.validate_fixture(mutated)
    assert case["expected_error"] in str(exc_info.value)


@pytest.mark.parametrize("command", ST01_NEGATIVE_CONTROLS["refused_commands"])
def test_negative_control_device_control_command_refused(command: str) -> None:
    assert policy.classify_command(command) == "refused"
    if command:
        perm = sup.PermissionRecord(**ST01_FIXTURE_DOC["base_permission"])
        query = sup.QueryContext(
            **{**ST01_FIXTURE_DOC["base_query"], "command": command}
        )
        record = sup.evaluate_supervised_response(
            perm,
            query,
            {"Status": "Acknowledged", command: "EXAMPLE-NEVER-RETAINED"},
        )
        assert record.status == sup.STATUS_UNSUPPORTED
        assert record.qualification.disposition == sup.QUALIFICATION_UNSUPPORTED
        assert record.qualification.supervised_fields_allowed is False
        assert record.qualification.selected_fields == ()
        assert record.partial_reasons == (sup.REASON_DEVICE_CONTROL,)
        assert record.enrollment_identifiers == {}
        assert record.to_dict()["zero_device_control_commands"] is True


@pytest.mark.parametrize(
    "case",
    ST01_NEGATIVE_CONTROLS["scope_and_context_mismatches"],
    ids=[case["id"] for case in ST01_NEGATIVE_CONTROLS["scope_and_context_mismatches"]],
)
def test_negative_control_scope_and_context_mismatch_fails_closed(
    case: dict[str, Any],
) -> None:
    perm = sup.PermissionRecord(
        **{**ST01_FIXTURE_DOC["base_permission"], **case["permission_override"]}
    )
    query = sup.QueryContext(
        **{**ST01_FIXTURE_DOC["base_query"], **case["query_override"]}
    )
    qual = sup.qualify_capabilities(perm, query)
    assert qual.disposition == case["expected_disposition"]
    assert qual.supervised_fields_allowed is False
    assert qual.selected_fields == ()
    assert qual.reasons == (case["expected_reason"],)

    rec = sup.evaluate_supervised_response(
        perm,
        query,
        {"Status": "Acknowledged", "QueryResponses": {"IsSupervised": True}},
    )
    assert rec.status == case["expected_status"]
    assert rec.partial_reasons == (case["expected_reason"],)
    assert rec.device_information == {}
    assert rec.enrollment_identifiers == {}


@pytest.mark.parametrize(
    "case",
    ST01_NEGATIVE_CONTROLS["malformed_and_error_responses"],
    ids=[case["id"] for case in ST01_NEGATIVE_CONTROLS["malformed_and_error_responses"]],
)
def test_negative_control_malformed_and_error_responses(case: dict[str, Any]) -> None:
    perm = sup.PermissionRecord(**ST01_FIXTURE_DOC["base_permission"])
    query = sup.QueryContext(
        **{**ST01_FIXTURE_DOC["base_query"], "command": case["command"]}
    )
    rec = sup.evaluate_supervised_response(perm, query, case["response"])
    assert rec.status == case["expected_status"]
    assert rec.partial_reasons == (case["expected_reason"],)
    assert rec.device_information == {}
    assert rec.installed_applications == ()
    assert rec.security_info == {}


def test_boundary_errors_sanitization_and_application_limits() -> None:
    perm = sup.PermissionRecord(**ST01_FIXTURE_DOC["base_permission"])
    base_query = ST01_FIXTURE_DOC["base_query"]
    di_query = sup.QueryContext(**base_query)

    # ErrorChain sanitization: bool ErrorCode -> None, whitespace normalization, max description length.
    overlong = "line1\n\t" + ("x" * (policy.MAX_ERROR_DESCRIPTION + 40))
    err_rec = sup.evaluate_supervised_response(
        perm,
        di_query,
        {
            "Status": "Error",
            "UDID": "SYNTH-IOS-UDID-0801",
            "ErrorChain": [
                "ignored-non-mapping",
                {
                    "ErrorCode": True,
                    "ErrorDomain": "  EXAMPLE   MDM  ",
                    "USEnglishDescription": overlong,
                },
            ],
        },
    )
    assert err_rec.status == sup.STATUS_DENIED
    assert err_rec.partial_reasons == (sup.REASON_ERROR_CHAIN,)
    assert len(err_rec.errors) == 1
    assert err_rec.errors[0]["error_code"] is None
    assert err_rec.errors[0]["error_domain"] == "EXAMPLE MDM"
    assert len(err_rec.errors[0]["description"]) == policy.MAX_ERROR_DESCRIPTION

    # MAX_APPLICATIONS cap and malformed application item handling.
    app_query = sup.QueryContext(**{**base_query, "command": "InstalledApplicationList"})
    many_apps = [
        {"Identifier": f"com.example.app.{idx}", "Name": f"App {idx}"}
        for idx in range(policy.MAX_APPLICATIONS + 2)
    ]
    capped = sup.evaluate_supervised_response(
        perm,
        app_query,
        {
            "Status": "Acknowledged",
            "UDID": "SYNTH-IOS-UDID-0801",
            "InstalledApplicationList": many_apps,
        },
    )
    assert capped.status == sup.STATUS_PARTIAL
    assert capped.partial_reasons == (sup.REASON_APPLICATION_LIMIT,)
    assert len(capped.installed_applications) == policy.MAX_APPLICATIONS

    bad_item = sup.evaluate_supervised_response(
        perm,
        app_query,
        {
            "Status": "Acknowledged",
            "UDID": "SYNTH-IOS-UDID-0801",
            "InstalledApplicationList": [{"Identifier": "com.example.ok"}, "bad-item"],
        },
    )
    assert bad_item.status == sup.STATUS_MALFORMED
    assert bad_item.partial_reasons == (f"{sup.REASON_APPLICATION_ITEM}[1]",)

    # Type guards and malformed JSON / missing fixture file errors.
    with pytest.raises(sup.SupervisedContractError, match="PermissionRecord"):
        sup.qualify_capabilities("not-a-perm", di_query)  # type: ignore[arg-type]
    with pytest.raises(sup.SupervisedContractError, match="QueryContext"):
        sup.qualify_capabilities(perm, "not-a-query")  # type: ignore[arg-type]
    with pytest.raises(sup.SupervisedContractError, match="SupervisedEvaluationRecord"):
        sup.catalog_projection({})  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="field_path"):
        policy.catalog_admission("")

    with tempfile.TemporaryDirectory() as tmpdir:
        bad_json = Path(tmpdir) / "bad.json"
        bad_json.write_text("{not-json", encoding="utf-8")
        with pytest.raises(sup.SupervisedContractError, match="invalid JSON"):
            sup.load_fixture(bad_json)
        with pytest.raises(sup.SupervisedContractError, match="cannot read fixture"):
            sup.load_fixture(Path(tmpdir) / "missing.json")


# --- 6. Scoped verification report & explicit unexercised capabilities -----


def test_scoped_verification_report_and_unexercised_capabilities() -> None:
    report = build_contract_verification_report()
    assert report["work_item"] == "UAD-E11-WP08-T01-ST02"
    assert report["issue"] == 802
    assert report["parent_issue"] == 779
    assert report["sibling_fixture_issue"] == 801
    assert report["schema_version"] == sup.SCHEMA_VERSION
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
    assert report["project_platforms"] == ["ios", "ipados", "macos"]
    assert report["exercised"] == {
        "st01_cases": 23,
        "parent_cases": 16,
        "st01_revocation_cases": 2,
        "invalid_permissions": 13,
        "invalid_queries": 8,
        "invalid_fixtures": 14,
        "refused_commands": 16,
        "scope_and_context_mismatches": 10,
        "malformed_and_error_responses": 7,
    }

    doc_lower = CONTRACT_DOC.lower()
    deferred_section = _extract_section(
        CONTRACT_DOC, "8. Deferred and unexercised"
    ).lower()
    assert "f3-approved-native" in deferred_section

    unexercised = report["unexercised_capabilities"]
    assert len(unexercised) >= 5
    for item in unexercised:
        assert item["id"]
        assert item["capability"]
        assert item["reason"]
        assert item["contract_reference"]
        assert item["doc_keyword"] in doc_lower
