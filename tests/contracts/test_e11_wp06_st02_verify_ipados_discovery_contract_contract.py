"""Offline contract verification suite for UAD-E11-WP06-T01-ST02 (#798).

Verifies the Apple iPadOS capability & trait mapping contract
(``docs/architecture/contracts/e11-06-apple-ipados.md``) and parent collector
implementation (``collectors/apple/ipados/e11_wp06_ipados_adapter.py`` and
``collectors/apple/ipados/e11_wp06_ipados_policy.py``, #777) against the sibling
ST01 synthetic fixtures under ``tests/fixtures/uad/e11/apple/ipados/`` (#797)
and the parent fixture bundle
``collectors/apple/ipados/e11_wp06_ipados_fixtures.json``.

Package-specific invariant:
    Shared Apple envelope retains iPadOS family and enrollment scope; no
    guessed hardware revision or desktop-style app enumeration.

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
IPADOS_DIR = ROOT / "collectors" / "apple" / "ipados"
MDM_DIR = ROOT / "collectors" / "apple" / "mdm"

IPADOS_POLICY_PATH = IPADOS_DIR / "e11_wp06_ipados_policy.py"
IPADOS_ADAPTER_PATH = IPADOS_DIR / "e11_wp06_ipados_adapter.py"
PARENT_FIXTURES_PATH = IPADOS_DIR / "e11_wp06_ipados_fixtures.json"
MDM_POLICY_PATH = MDM_DIR / "apple_mdm_policy.py"
MDM_ADAPTER_PATH = MDM_DIR / "apple_mdm.py"

ST01_FIXTURE_DIR = ROOT / "tests" / "fixtures" / "uad" / "e11" / "apple" / "ipados"
ST01_FIXTURES_PATH = ST01_FIXTURE_DIR / "fixtures.json"
ST01_EXPECTED_OUTPUTS_PATH = ST01_FIXTURE_DIR / "expected_outputs.json"
ST01_NEGATIVE_CONTROLS_PATH = ST01_FIXTURE_DIR / "negative-controls.json"

CONTRACT_DOC_PATH = ROOT / "docs" / "architecture" / "contracts" / "e11-06-apple-ipados.md"
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"
OBSERVATION_SCHEMA_PATH = ROOT / "schemas" / "observations" / "v1.json"
PLATFORM_MATRIX_PATH = ROOT / "project" / "platform-matrix.yaml"

POLICY_MODULE_KEY = "uad_e11_wp06_st02_ipados_policy"
MDM_POLICY_MODULE_KEY = "uad_e11_wp06_st02_apple_mdm_policy"
MDM_MODULE_KEY = "uad_e11_wp06_st02_apple_mdm"
ADAPTER_MODULE_KEY = "uad_e11_wp06_st02_ipados_adapter"

INVARIANT_STATEMENT = (
    "Shared Apple envelope retains iPadOS family and enrollment scope; "
    "no guessed hardware revision or desktop-style app enumeration."
)

# Explicit record of capabilities intentionally not exercised in this offline
# contract verification suite (aligned with Section 9 of e11-06-apple-ipados.md).
UNEXERCISED_CAPABILITIES: tuple[dict[str, str], ...] = (
    {
        "id": "live-ipados-device-and-mdm-server",
        "capability": "Live iPadOS device telemetry and live Apple MDM server command/response exchange",
        "reason": "Offline verification consumes recorded synthetic JSON payloads only; live socket and subprocess I/O are blocked.",
        "contract_section_9_keyword": "live ipados device",
    },
    {
        "id": "platform-matrix-hardware-replay",
        "capability": "Approved hardware replay upgrading iPad or iPhone from not-yet-verified in project/platform-matrix.yaml",
        "reason": "project/platform-matrix.yaml retains status not-yet-verified with evidence: null pending approved replay evidence.",
        "contract_section_9_keyword": "not-yet-verified",
    },
    {
        "id": "primary-evidenced-hardware-revision",
        "capability": "Primary-evidenced board or silicon hardware revision lookup from an approved hardware source",
        "reason": "Offline contract verification enforces hardware_revision='unknown' and hardware_revision_guessed=False without guessing.",
        "contract_section_9_keyword": "replay evidence",
    },
    {
        "id": "live-postgresql-three-collections-persistence",
        "capability": "PostgreSQL user_data, hardware_catalog, and software_catalog table persistence",
        "reason": "Collector emits in-memory IpadosInventoryRecord envelopes and catalog_projection() outputs without database I/O.",
        "contract_section_9_keyword": "live mdm server",
    },
)

STDLIB_AND_SIBLING_IMPORTS_ALLOWED = frozenset(
    {
        "__future__",
        "apple_mdm",
        "apple_mdm_policy",
        "collections.abc",
        "dataclasses",
        "datetime",
        "e11_wp06_ipados_policy",
        "hashlib",
        "importlib.util",
        "json",
        "pathlib",
        "re",
        "sys",
        "types",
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

_UUID_LOWER_RX = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"
)
_UTC_Z_RX = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z$")
_MAC_RX = re.compile(r"\b(?:[0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}\b")
_HOST_RX = re.compile(r"\b[a-z0-9-]+\.[a-z0-9.-]+\b")


def _load_module(
    name: str,
    path: Path,
    *,
    temp_aliases: dict[str, ModuleType] | None = None,
) -> ModuleType:
    """Load a module using a per-WP sys.modules key before spec.loader.exec_module."""
    existing = sys.modules.get(name)
    if existing is not None and getattr(existing, "__file__", None) == str(path):
        return existing
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise ImportError(f"cannot create module spec for {path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod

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


ipados_policy = _load_module(POLICY_MODULE_KEY, IPADOS_POLICY_PATH)
apple_mdm_policy = _load_module(MDM_POLICY_MODULE_KEY, MDM_POLICY_PATH)
apple_mdm = _load_module(
    MDM_MODULE_KEY,
    MDM_ADAPTER_PATH,
    temp_aliases={"apple_mdm_policy": apple_mdm_policy},
)
ipados = _load_module(
    ADAPTER_MODULE_KEY,
    IPADOS_ADAPTER_PATH,
    temp_aliases={
        "e11_wp06_ipados_policy": ipados_policy,
        "apple_mdm_policy": apple_mdm_policy,
        "apple_mdm": apple_mdm,
    },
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


@pytest.fixture(autouse=True)
def _forbid_live_network_and_subprocesses() -> Any:
    """Guarantee all tests remain 100% offline with zero subprocess or network I/O."""
    with (
        unittest.mock.patch.object(
            socket,
            "socket",
            side_effect=AssertionError("offline contract suite: no socket creation"),
        ),
        unittest.mock.patch.object(
            socket,
            "create_connection",
            side_effect=AssertionError("offline contract suite: no network connection"),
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


def _build_scope(base_scope: dict[str, Any], case: dict[str, Any]) -> Any:
    merged = {**base_scope, **case["scope"]}
    if merged.get("pagination") is not None:
        merged["pagination"] = apple_mdm.Pagination(**merged["pagination"])
    return ipados.IpadosScope(surface=case["surface"], **merged)


def _apply_mutation(document: dict[str, Any], mutation: dict[str, Any]) -> dict[str, Any]:
    mutated = copy.deepcopy(document)
    op = mutation["op"]
    if op == "set_top":
        mutated[mutation["key"]] = mutation["value"]
    elif op == "set_meta":
        mutated["apple_ipados"][mutation["key"]] = mutation["value"]
    elif op == "duplicate_case_id":
        mutated["cases"][mutation["target_index"]]["id"] = mutated["cases"][
            mutation["source_index"]
        ]["id"]
    elif op == "set_case":
        mutated["cases"][mutation["index"]][mutation["key"]] = mutation["value"]
    elif op == "strip_tag":
        target = mutation["tag"]
        for case in mutated["cases"]:
            remaining = [tag for tag in case["tags"] if tag != target]
            case["tags"] = remaining or ["ipados_supervised"]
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


def _assert_shared_ipados_envelope_invariants(
    record: Any, scope: Any, case: dict[str, Any]
) -> dict[str, Any]:
    case_id = case["id"]
    expected = case["expected"]
    dumped = record.to_dict()

    assert record.status == expected["status"], case_id
    assert record.os_family == expected["os_family"] == "ipados", case_id
    assert record.device_class == expected["device_class"] == "iPad", case_id
    assert record.scope.enrollment_mode == expected["enrollment_mode"], case_id
    assert record.capability_profile["status"] == expected["capability_profile_status"], case_id
    assert record.hardware_revision == expected["hardware_revision"] == "unknown", case_id
    assert record.hardware_revision_guessed is expected["hardware_revision_guessed"] is False, case_id
    assert (
        record.desktop_app_enumeration_supported
        is expected["desktop_app_enumeration_supported"]
        is False
    ), case_id
    assert record.app_enumeration_scope == expected["app_enumeration_scope"], case_id
    assert list(record.partial_reasons) == expected["partial_reasons"], case_id
    assert list(record.redacted_fields) == expected["redacted_fields"], case_id
    assert list(record.user_data_fields) == expected["user_data_fields"], case_id

    assert dumped["source"] == "apple_ipados", case_id
    assert dumped["collection"] == "user_data", case_id
    assert dumped["schema_version"] == ipados.SCHEMA_VERSION == "1.0.0", case_id
    assert dumped["collector_version"] == ipados.COLLECTOR_VERSION == "1.0.0", case_id
    assert dumped["os_family"] == "ipados", case_id
    assert dumped["device_class"] == "iPad", case_id
    assert dumped["status"] in ipados.STATUSES, case_id

    max_len = OBSERVATION_SCHEMA["properties"]["source_record_id"]["maxLength"]
    assert dumped["source_record_id"].startswith(f"apple-ipados:{case['surface']}:"), case_id
    assert 1 <= len(dumped["source_record_id"]) <= max_len, case_id
    assert re.fullmatch(r"^[0-9a-f]{64}$", dumped["raw_payload_sha256"]), case_id

    es = dumped["enrollment_scope"]
    assert es == scope.to_dict(), case_id
    assert _UUID_LOWER_RX.fullmatch(es["tenant_id"]), case_id
    assert _UUID_LOWER_RX.fullmatch(es["device_id"]), case_id
    assert _UTC_Z_RX.fullmatch(es["queried_at"]), case_id
    assert _UTC_Z_RX.fullmatch(es["evaluated_at"]), case_id

    assert dumped["passive_discovery_only"] is True, case_id
    assert dumped["zero_device_control_commands"] is True, case_id
    assert dumped["compute_opt_in_granted"] is False, case_id
    assert dumped["platform_matrix_status"] == "not-yet-verified", case_id

    assert "enrollment_scope.tenant_id" in dumped["user_data_fields"], case_id
    assert "enrollment_scope.device_id" in dumped["user_data_fields"], case_id

    if dumped["status"] == ipados.STATUS_COMPLETE:
        assert dumped["partial_reasons"] == [], case_id
    else:
        assert len(dumped["partial_reasons"]) >= 1, case_id

    if dumped["status"] in {
        ipados.STATUS_DENIED,
        ipados.STATUS_DEFERRED,
        ipados.STATUS_UNSUPPORTED,
        ipados.STATUS_MALFORMED,
    }:
        assert dumped["device_information"] == {}, case_id
        assert dumped["permitted_traits"] == {}, case_id
        assert dumped["security_info"] == {}, case_id

    return dumped


def build_contract_verification_report() -> dict[str, Any]:
    """Build deterministic scoped verification report for UAD-E11-WP06-T01-ST02."""
    return {
        "work_item": "UAD-E11-WP06-T01-ST02",
        "issue": 798,
        "parent_issue": 777,
        "sibling_fixture_issue": 797,
        "contract": "uad.e11.apple.ipados",
        "schema_version": ipados.SCHEMA_VERSION,
        "collector_version": ipados.COLLECTOR_VERSION,
        "invariant": INVARIANT_STATEMENT,
        "permitted_surfaces": sorted(ipados_policy.PERMITTED_SURFACES),
        "enrollment_modes": [
            *ipados_policy.ENROLLMENT_MODES,
            ipados_policy.UNKNOWN_ENROLLMENT,
        ],
        "exercised": {
            "st01_cases": len(ST01_FIXTURE_DOC["cases"]),
            "st01_expected_outputs": len(ST01_EXPECTED_DOC["cases"]),
            "parent_cases": len(PARENT_FIXTURE_DOC["cases"]),
            "invalid_scopes": len(ST01_NEGATIVE_CONTROLS["invalid_scopes"]),
            "invalid_fixtures": len(ST01_NEGATIVE_CONTROLS["invalid_fixtures"]),
            "refused_desktop_surfaces": len(ST01_NEGATIVE_CONTROLS["refused_desktop_surfaces"]),
            "refused_device_control_commands": len(
                ST01_NEGATIVE_CONTROLS["refused_device_control_commands"]
            ),
            "profile_freshness_boundaries": len(
                ST01_NEGATIVE_CONTROLS["profile_freshness_boundaries"]
            ),
        },
        "offline_only": True,
        "live_device_used": False,
        "live_network_used": False,
        "zero_device_control_commands": True,
        "desktop_app_enumeration_supported": False,
        "hardware_revision_guessed": False,
        "unknown_denied_separated": True,
        "unexercised_capabilities": [dict(item) for item in UNEXERCISED_CAPABILITIES],
    }


# --- 1. Per-WP sys.modules registration, AST offline safety & doc alignment --


def test_per_wp_sys_modules_registration_and_policy_binding() -> None:
    assert sys.modules[POLICY_MODULE_KEY] is ipados_policy
    assert sys.modules[MDM_POLICY_MODULE_KEY] is apple_mdm_policy
    assert sys.modules[MDM_MODULE_KEY] is apple_mdm
    assert sys.modules[ADAPTER_MODULE_KEY] is ipados
    assert ipados.ipados_policy is ipados_policy
    assert ipados.apple_mdm_policy is apple_mdm_policy
    assert ipados.apple_mdm is apple_mdm
    assert ipados_policy.__file__ == str(IPADOS_POLICY_PATH)
    assert ipados.__file__ == str(IPADOS_ADAPTER_PATH)


def test_collector_modules_are_stdlib_only_and_free_of_io_or_control_dispatch() -> None:
    for path in (IPADOS_POLICY_PATH, IPADOS_ADAPTER_PATH):
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    root_pkg = alias.name.split(".", 1)[0]
                    assert root_pkg not in FORBIDDEN_RUNTIME_IMPORTS, (path.name, alias.name)
                    assert alias.name in STDLIB_AND_SIBLING_IMPORTS_ALLOWED, (
                        path.name,
                        alias.name,
                    )
            elif isinstance(node, ast.ImportFrom):
                assert node.module is not None
                root_pkg = node.module.split(".", 1)[0]
                assert root_pkg not in FORBIDDEN_RUNTIME_IMPORTS, (path.name, node.module)
                assert node.module in STDLIB_AND_SIBLING_IMPORTS_ALLOWED, (
                    path.name,
                    node.module,
                )

    assert ipados_policy.PERMITTED_SURFACES == frozenset(
        {"DeviceInformation", "InstalledApplicationList", "SecurityInfo", "AppScopedDeviceTraits"}
    )


def test_contract_doc_three_collections_and_platform_matrix_alignment() -> None:
    assert "UAD-E11-WP06-T01" in CONTRACT_DOC
    assert "#777" in CONTRACT_DOC
    assert "#797" in CONTRACT_DOC
    assert "#798" in CONTRACT_DOC

    parent_fixture = ipados.load_fixture(PARENT_FIXTURES_PATH)
    assert _extract_marked_block(CONTRACT_DOC, "PLATFORM COMPARISON TABLE") == (
        ipados_policy.render_platform_comparison_table()
    )
    assert _extract_marked_block(CONTRACT_DOC, "FIELD POLICY TABLE") == (
        ipados_policy.render_field_policy_table()
    )
    assert _extract_marked_block(CONTRACT_DOC, "CASE TABLE") == (
        ipados.render_case_table(parent_fixture)
    )
    for url in ipados_policy.PINNED_REFERENCES.values():
        assert url in CONTRACT_DOC, url

    assert "## 1. User Data Collection" in THREE_COLLECTIONS_DOC
    assert "## 2. Universal Hardware Catalog" in THREE_COLLECTIONS_DOC
    assert "## 3. Universal Software Catalog" in THREE_COLLECTIONS_DOC
    assert "Unknown revisions remain unknown until evidenced." in THREE_COLLECTIONS_DOC

    by_platform = {entry["platform"]: entry for entry in PLATFORM_MATRIX["platforms"]}
    for name in ("iPad", "iPhone", "macOS Intel", "macOS Apple Silicon"):
        assert by_platform[name]["status"] == "not-yet-verified", name
        assert by_platform[name]["evidence"] is None, name


# --- 2. ST01 & parent fixture validation, hygiene & replay -------------------


def test_st01_and_parent_fixtures_are_synthetic_pinned_and_clean() -> None:
    st01 = ipados.load_fixture(ST01_FIXTURES_PATH)
    parent = ipados.load_fixture(PARENT_FIXTURES_PATH)
    for doc in (st01, parent):
        assert doc["synthetic"] is True
        assert doc["contract"] == "uad.e11.apple.ipados"
        meta = doc["apple_ipados"]
        assert meta["documentation_read_at"] == ipados_policy.DOCUMENTATION_READ_AT
        assert meta["platform_matrix_status"] == "not-yet-verified"
        assert meta["profile_id"] == ipados_policy.PINNED_CAPABILITY_PROFILE["profile_id"]
        assert (
            meta["profile_version"]
            == ipados_policy.PINNED_CAPABILITY_PROFILE["profile_version"]
        )
        assert meta["pinned_at"] == ipados_policy.PINNED_CAPABILITY_PROFILE["pinned_at"]

    assert ST01_EXPECTED_DOC["synthetic"] is True
    assert ST01_EXPECTED_DOC["contains_real_pii_or_serials"] is False
    assert ST01_NEGATIVE_CONTROLS["synthetic"] is True
    assert ST01_NEGATIVE_CONTROLS["contains_real_pii_or_serials"] is False

    st01_ids = [case["id"] for case in ST01_FIXTURE_DOC["cases"]]
    expected_ids = list(ST01_EXPECTED_DOC["cases"])
    assert set(st01_ids) == set(expected_ids)
    assert len(st01_ids) == len(expected_ids)

    for path in (
        ST01_FIXTURES_PATH,
        ST01_EXPECTED_OUTPUTS_PATH,
        ST01_NEGATIVE_CONTROLS_PATH,
        PARENT_FIXTURES_PATH,
    ):
        raw = path.read_text(encoding="utf-8")
        assert "BEGIN " not in raw, path.name
        assert not re.search(r"AKIA[0-9A-Z]{16}", raw), path.name
        assert not re.search(r"gh[pousr]_[A-Za-z0-9]{20,}", raw), path.name
        assert not re.search(r"xox[baprs]-[A-Za-z0-9-]{10,}", raw), path.name
        for mac in _MAC_RX.findall(raw):
            assert mac.startswith("02:00:00:"), (path.name, mac)

    for case in st01["cases"]:
        payload = case["payload"]
        qr = payload.get("QueryResponses") if isinstance(payload, dict) else None
        if isinstance(qr, dict) and "HostName" in qr:
            assert qr["HostName"].endswith(".example.invalid"), case["id"]
            assert _HOST_RX.match(qr["HostName"]), case["id"]
        if isinstance(qr, dict) and "SerialNumber" in qr:
            assert qr["SerialNumber"].startswith(("SYNTH-", "EXAMPLE-")), case["id"]


@pytest.mark.parametrize(
    "case",
    ST01_FIXTURE_DOC["cases"],
    ids=[case["id"] for case in ST01_FIXTURE_DOC["cases"]],
)
def test_st01_fixture_case_matches_collector_and_expected_outputs(
    case: dict[str, Any],
) -> None:
    scope = _build_scope(ST01_FIXTURE_DOC["base_scope"], case)
    record = ipados.collect_ipados_record(
        case["payload"], scope, profile=case.get("profile_override")
    )
    _assert_shared_ipados_envelope_invariants(record, scope, case)

    full_expected = ST01_EXPECTED_DOC["cases"][case["id"]]
    assert record.installed_applications_complete is full_expected["installed_applications_complete"]
    assert dict(record.permitted_traits) == full_expected["permitted_traits"]

    exp_prof = full_expected["capability_profile"]
    assert record.capability_profile["status"] == exp_prof["status"]
    assert record.capability_profile["is_stale"] is exp_prof["is_stale"]
    assert record.capability_profile["stale_reasons"] == exp_prof["stale_reasons"]
    assert record.capability_profile["model_matched"] is exp_prof["model_matched"]
    assert record.capability_profile["traits_verified"] is exp_prof["traits_verified"]
    assert record.capability_profile["traits"].get("soc_family") == exp_prof["soc_family"]
    assert record.capability_profile["hardware_revision"] == "unknown"

    projection = ipados.catalog_projection(record)
    assert projection == full_expected["catalog_projection"]
    assert projection["catalog_id"] is None
    assert projection["match_confidence"] is None

    replay = ipados.collect_ipados_record(
        copy.deepcopy(case["payload"]), scope, profile=case.get("profile_override")
    )
    assert record.source_record_id == replay.source_record_id
    assert record.raw_payload_sha256 == replay.raw_payload_sha256


@pytest.mark.parametrize(
    "case",
    PARENT_FIXTURE_DOC["cases"],
    ids=[case["id"] for case in PARENT_FIXTURE_DOC["cases"]],
)
def test_parent_fixture_case_matches_collector_contract(case: dict[str, Any]) -> None:
    scope = _build_scope(PARENT_FIXTURE_DOC["base_scope"], case)
    record = ipados.collect_ipados_record(
        case["payload"], scope, profile=case.get("profile_override")
    )
    _assert_shared_ipados_envelope_invariants(record, scope, case)

    replay = ipados.collect_ipados_record(
        copy.deepcopy(case["payload"]), scope, profile=case.get("profile_override")
    )
    assert record.source_record_id == replay.source_record_id
    assert record.raw_payload_sha256 == replay.raw_payload_sha256


# --- 3. Package-specific invariants: iPadOS vs iOS, pagination, no guessing -


def test_ipados_never_equates_with_ios_or_macos_and_retains_ipad_traits() -> None:
    base = ST01_FIXTURE_DOC["base_scope"]
    by_id = {case["id"]: case for case in ST01_FIXTURE_DOC["cases"]}

    # Wi-Fi-only M1 iPad vs Cellular M1 iPad vs A14 non-Apple-Silicon iPad
    wifi_rec = ipados.collect_ipados_record(
        by_id["ipados-supervised-wifi-m1-shared"]["payload"],
        _build_scope(base, by_id["ipados-supervised-wifi-m1-shared"]),
    )
    assert wifi_rec.permitted_traits["shared_ipad_multi_user"] is True
    assert wifi_rec.permitted_traits["cellular_telemetry_state"] == "not_applicable_wifi_only"
    assert wifi_rec.permitted_traits["is_apple_silicon"] is True
    assert wifi_rec.permitted_traits["stage_manager_documented"] is True
    assert wifi_rec.permitted_traits["apple_pencil_documented"] is True
    assert "EXAMPLE-REV-DROPPED" not in json.dumps(wifi_rec.to_dict())
    assert "EXAMPLE-PUSH-TOKEN-6001" not in json.dumps(wifi_rec.to_dict())

    cell_rec = ipados.collect_ipados_record(
        by_id["ipados-supervised-cellular-m1"]["payload"],
        _build_scope(base, by_id["ipados-supervised-cellular-m1"]),
    )
    assert cell_rec.permitted_traits["cellular_telemetry_state"] == "observed_supervised_user_data"
    assert "IMEI" in cell_rec.device_information
    assert "MEID" in cell_rec.device_information
    cell_proj_str = json.dumps(ipados.catalog_projection(cell_rec))
    for secret in ("IMEI", "MEID", "SerialNumber", "UDID", "WiFiMAC", "BluetoothMAC"):
        assert secret not in cell_proj_str

    a14_rec = ipados.collect_ipados_record(
        by_id["ipados-supervised-a14-non-apple-silicon"]["payload"],
        _build_scope(base, by_id["ipados-supervised-a14-non-apple-silicon"]),
    )
    assert a14_rec.permitted_traits["is_apple_silicon"] is False
    assert a14_rec.permitted_traits["stage_manager_documented"] is False
    assert a14_rec.permitted_traits["apple_pencil_documented"] is True

    # All non-iPadOS scope families are refused
    for rejected_family in sorted(ipados_policy.REJECTED_OS_FAMILIES):
        scope = ipados.IpadosScope(
            **{**base, "os_family": rejected_family},
            surface="DeviceInformation",
        )
        rec = ipados.collect_ipados_record({"Status": "Acknowledged"}, scope)
        expected_reason = (
            ipados.REASON_UNSUPPORTED_OS_IOS
            if rejected_family == ipados_policy.OS_FAMILY_IOS
            else ipados.REASON_UNSUPPORTED_OS_OTHER
        )
        assert rec.status == ipados.STATUS_UNSUPPORTED
        assert rec.partial_reasons == (expected_reason,)
        assert rec.device_information == {}
        assert rec.permitted_traits == {}

    # iPhone/iOS/macOS payloads sent under ipados scope fail closed as malformed
    for mismatch_id, expected_reason in (
        ("ios-iphone-payload-in-ipados-scope-rejected", ipados.REASON_IOS_IN_IPADOS),
        ("ios-uidevice-in-ipados-app-scoped-rejected", ipados.REASON_IOS_IN_IPADOS),
        ("macos-payload-in-ipados-scope-rejected", ipados.REASON_NON_IPADOS_IN_IPADOS),
    ):
        rec = ipados.collect_ipados_record(
            by_id[mismatch_id]["payload"],
            _build_scope(base, by_id[mismatch_id]),
        )
        assert rec.status == ipados.STATUS_MALFORMED
        assert rec.partial_reasons == (expected_reason,)
        assert rec.device_information == {}
        assert rec.app_scoped_traits == {}
        assert rec.permitted_traits == {}


def test_pagination_byod_and_unmanaged_app_scoped_boundaries() -> None:
    base = ST01_FIXTURE_DOC["base_scope"]
    by_id = {case["id"]: case for case in ST01_FIXTURE_DOC["cases"]}

    # Paginated InstalledApplicationList keeps scope pagination and marks incomplete until unpaginated
    p0 = ipados.collect_ipados_record(
        by_id["ipados-supervised-installed-apps-page-0"]["payload"],
        _build_scope(base, by_id["ipados-supervised-installed-apps-page-0"]),
    )
    p1 = ipados.collect_ipados_record(
        by_id["ipados-supervised-installed-apps-last-page"]["payload"],
        _build_scope(base, by_id["ipados-supervised-installed-apps-last-page"]),
    )
    assert p0.scope.pagination.page_index == 0
    assert p0.scope.pagination.next_token == "EXAMPLE-PAGE-TOKEN-1"
    assert p0.installed_applications_complete is False
    assert p1.scope.pagination.page_index == 1
    assert p1.scope.pagination.next_token is None
    assert p1.status == ipados.STATUS_COMPLETE
    assert p1.installed_applications == ()
    assert p0.source_record_id != p1.source_record_id

    # Unpaginated empty supervised list is complete and does not infer uninstalls
    unpaginated_empty = ipados.collect_ipados_record(
        {"Status": "Acknowledged", "UDID": "EXAMPLE-IPAD-UDID-6001", "InstalledApplicationList": []},
        ipados.IpadosScope(**base, surface="InstalledApplicationList"),
    )
    assert unpaginated_empty.status == ipados.STATUS_COMPLETE
    assert unpaginated_empty.installed_applications == ()
    assert unpaginated_empty.installed_applications_complete is True
    assert unpaginated_empty.app_enumeration_scope == "mdm_supervised_full"

    # BYOD strips leaked hardware IDs and rejects IsMultiUser=True
    byod_rec = ipados.collect_ipados_record(
        by_id["ipados-byod-device-information-withheld"]["payload"],
        _build_scope(base, by_id["ipados-byod-device-information-withheld"]),
    )
    assert byod_rec.permitted_traits["shared_ipad_multi_user"] == "not_applicable_byod"
    assert byod_rec.permitted_traits["cellular_telemetry_state"] == "withheld_byod"
    assert ipados.REASON_SHARED_IPAD_REQUIRES_SUPERVISED in byod_rec.partial_reasons
    byod_serialized = json.dumps(byod_rec.to_dict())
    for leaked in (
        "SYNTH-BYOD-SERIAL-6001",
        "EXAMPLE-BYOD-UDID-6001",
        "EXAMPLE-BYOD-IMEI-6001",
        "02:00:00:00:60:99",
        "02:00:00:00:60:98",
    ):
        assert leaked not in byod_serialized

    # Unmanaged app-scoped context allows AppScopedDeviceTraits only, never MDM surfaces
    for mdm_surface in ("DeviceInformation", "InstalledApplicationList", "SecurityInfo"):
        scope = ipados.IpadosScope(
            **{**base, "enrollment_mode": "unmanaged_app_scoped"},
            surface=mdm_surface,
        )
        rec = ipados.collect_ipados_record({"Status": "Acknowledged"}, scope)
        assert rec.status == ipados.STATUS_UNSUPPORTED
        assert rec.app_enumeration_scope == "app_scoped_self_only"
        expected_reason = (
            ipados.REASON_MDM_REQUIRED_FOR_APP_LIST
            if mdm_surface == "InstalledApplicationList"
            else ipados.REASON_MDM_REQUIRED_FOR_SURFACE
        )
        assert rec.partial_reasons == (expected_reason,)

    # Malformed AppScopedDeviceTraits payloads fail closed
    unmanaged_scope = ipados.IpadosScope(
        **{**base, "enrollment_mode": "unmanaged_app_scoped"},
        surface="AppScopedDeviceTraits",
    )
    non_obj = ipados.collect_ipados_record(["not-an-object"], unmanaged_scope)
    assert non_obj.status == ipados.STATUS_MALFORMED
    assert non_obj.partial_reasons == (ipados.REASON_PAYLOAD_NOT_OBJECT,)

    missing_traits = ipados.collect_ipados_record({"AppScopedDeviceTraits": None}, unmanaged_scope)
    assert missing_traits.status == ipados.STATUS_MALFORMED
    assert missing_traits.partial_reasons == (ipados.REASON_MISSING_APP_SCOPED_TRAITS,)


# --- 4. Explicit unknown / denied separation & zero guessed revisions --------


def test_explicit_unknown_vs_denied_separation_and_zero_guessed_revision() -> None:
    base = ST01_FIXTURE_DOC["base_scope"]
    by_id = {case["id"]: case for case in ST01_FIXTURE_DOC["cases"]}

    # 1. Unknown model -> partial with unknown_model profile status, never denied or guessed
    for unknown_id in (
        "unknown-ipados-model-no-guessed-revision",
        "unknown-ipados-model-missing-modelname",
    ):
        rec = ipados.collect_ipados_record(
            by_id[unknown_id]["payload"],
            _build_scope(base, by_id[unknown_id]),
        )
        assert rec.status == ipados.STATUS_PARTIAL
        assert rec.status != ipados.STATUS_DENIED
        assert rec.capability_profile["status"] == "unknown_model"
        assert rec.capability_profile["traits_verified"] is False
        assert rec.capability_profile["traits"] == {}
        assert rec.partial_reasons == (ipados.REASON_UNKNOWN_MODEL,)
        assert rec.hardware_revision == "unknown"
        assert rec.hardware_revision_guessed is False
        assert rec.permitted_traits["is_apple_silicon"] == "unknown"
        assert rec.permitted_traits["stage_manager_documented"] == "unknown"
        assert rec.permitted_traits["apple_pencil_documented"] == "unknown"

    # 2. Stale capability profile -> partial with stale profile status, never denied
    for stale_id in (
        "stale-capability-profile-age-exceeded",
        "stale-capability-profile-backdated",
        "stale-capability-profile-os-ceiling",
        "stale-capability-profile-override",
    ):
        case = by_id[stale_id]
        rec = ipados.collect_ipados_record(
            case["payload"],
            _build_scope(base, case),
            profile=case.get("profile_override"),
        )
        assert rec.status == ipados.STATUS_PARTIAL
        assert rec.status != ipados.STATUS_DENIED
        assert rec.capability_profile["status"] == "stale"
        assert rec.capability_profile["traits_verified"] is False
        assert rec.capability_profile["traits"] == {}
        assert rec.partial_reasons == (ipados.REASON_STALE_PROFILE,)

    # 3. Stale AND unknown model retains both explicit reasons
    both_rec = ipados.collect_ipados_record(
        by_id["stale-and-unknown-ipados-model"]["payload"],
        _build_scope(base, by_id["stale-and-unknown-ipados-model"]),
    )
    assert both_rec.status == ipados.STATUS_PARTIAL
    assert both_rec.capability_profile["status"] == "stale_and_unknown_model"
    assert both_rec.partial_reasons == (
        ipados.REASON_STALE_PROFILE,
        ipados.REASON_UNKNOWN_MODEL,
    )

    # 4. Unknown enrollment mode -> unsupported (distinct from denied)
    unknown_enroll = ipados.collect_ipados_record(
        by_id["malformed-unknown-enrollment"]["payload"],
        _build_scope(base, by_id["malformed-unknown-enrollment"]),
    )
    assert unknown_enroll.status == ipados.STATUS_UNSUPPORTED
    assert unknown_enroll.status != ipados.STATUS_DENIED
    assert unknown_enroll.partial_reasons == (apple_mdm.REASON_UNSUPPORTED_ENROLLMENT,)

    # 5. Deferred NotNow -> deferred (distinct from denied and unknown)
    deferred_rec = ipados.collect_ipados_record(
        by_id["deferred-mdm-not-now"]["payload"],
        _build_scope(base, by_id["deferred-mdm-not-now"]),
    )
    assert deferred_rec.status == ipados.STATUS_DEFERRED
    assert deferred_rec.status != ipados.STATUS_DENIED
    assert deferred_rec.partial_reasons == (apple_mdm.REASON_NOT_NOW,)

    # 6. Denied cases -> explicit denied status (MDM ErrorChain and BYOD unscoped app list)
    for denied_id, expected_reason in (
        ("denied-mdm-error-chain", apple_mdm.REASON_ERROR_CHAIN),
        ("ipados-byod-installed-apps-denied-unscoped", apple_mdm.REASON_MANAGED_APPS_ONLY),
    ):
        denied_rec = ipados.collect_ipados_record(
            by_id[denied_id]["payload"],
            _build_scope(base, by_id[denied_id]),
        )
        assert denied_rec.status == ipados.STATUS_DENIED, denied_id
        assert denied_rec.status not in {
            ipados.STATUS_UNSUPPORTED,
            ipados.STATUS_PARTIAL,
            ipados.STATUS_DEFERRED,
            ipados.STATUS_MALFORMED,
        }, denied_id
        assert denied_rec.partial_reasons == (expected_reason,), denied_id

    byod_null_apps = ipados.collect_ipados_record(
        {"Status": "Acknowledged", "EnrollmentID": "EXAMPLE-ENROLLMENT-IPAD-6001", "InstalledApplicationList": []},
        ipados.IpadosScope(
            **{**base, "enrollment_mode": "byod_user_enrollment", "managed_apps_only": None},
            surface="InstalledApplicationList",
        ),
    )
    assert byod_null_apps.status == ipados.STATUS_DENIED
    assert byod_null_apps.partial_reasons == (apple_mdm.REASON_MANAGED_APPS_ONLY,)

    # 7. Guessed hardware revision is strictly forbidden
    with pytest.raises(
        ipados.IpadosContractError,
        match=ipados.REASON_GUESSED_REVISION_FORBIDDEN,
    ):
        ipados.IpadosScope(**base, surface="DeviceInformation", allow_guessed_revision=True)


# --- 5. All ST01 negative controls, refusal gates & catalog isolation -------


@pytest.mark.parametrize(
    "case",
    ST01_NEGATIVE_CONTROLS["invalid_scopes"],
    ids=[case["id"] for case in ST01_NEGATIVE_CONTROLS["invalid_scopes"]],
)
def test_negative_control_invalid_scope_fails_closed(case: dict[str, Any]) -> None:
    data = {**ST01_FIXTURE_DOC["base_scope"], **case["override"]}
    surface = data.pop("surface", "DeviceInformation")
    with pytest.raises(ipados.IpadosContractError) as exc_info:
        ipados.IpadosScope(surface=surface, **data)
    assert case["expected_error"] in str(exc_info.value)


@pytest.mark.parametrize(
    "case",
    ST01_NEGATIVE_CONTROLS["invalid_fixtures"],
    ids=[case["id"] for case in ST01_NEGATIVE_CONTROLS["invalid_fixtures"]],
)
def test_negative_control_invalid_fixture_fails_closed(case: dict[str, Any]) -> None:
    mutated = _apply_mutation(ST01_FIXTURE_DOC, case["mutation"])
    with pytest.raises(ipados.IpadosContractError) as exc_info:
        ipados.validate_fixture(mutated)
    assert case["expected_error"] in str(exc_info.value)


@pytest.mark.parametrize("surface", ST01_NEGATIVE_CONTROLS["refused_desktop_surfaces"])
def test_negative_control_desktop_app_enumeration_refused(surface: str) -> None:
    assert ipados_policy.classify_surface(surface) == "desktop_enum"
    scope = ipados.IpadosScope(**ST01_FIXTURE_DOC["base_scope"], surface=surface)
    rec = ipados.collect_ipados_record({"Status": "Acknowledged"}, scope)
    assert rec.status == ipados.STATUS_UNSUPPORTED
    assert rec.partial_reasons == (ipados.REASON_DESKTOP_APP_ENUM,)
    assert rec.desktop_app_enumeration_supported is False
    assert rec.app_enumeration_scope == "none"
    assert rec.installed_applications is None
    assert rec.zero_device_control_commands is True


@pytest.mark.parametrize(
    "command", ST01_NEGATIVE_CONTROLS["refused_device_control_commands"]
)
def test_negative_control_zero_device_control_and_compute_commands(
    command: str,
) -> None:
    assert ipados_policy.classify_surface(command) == "refused"
    scope = ipados.IpadosScope(**ST01_FIXTURE_DOC["base_scope"], surface=command)
    rec = ipados.collect_ipados_record(
        {"Status": "Acknowledged", "UDID": "EXAMPLE-IPAD-UDID-6001"}, scope
    )
    assert rec.status == ipados.STATUS_UNSUPPORTED
    assert rec.partial_reasons == (apple_mdm.REASON_DEVICE_CONTROL,)
    assert rec.zero_device_control_commands is True
    assert rec.passive_discovery_only is True
    assert rec.compute_opt_in_granted is False
    assert rec.enrollment_identifiers == {}
    assert rec.device_information == {}
    assert rec.installed_applications is None
    assert rec.security_info == {}


@pytest.mark.parametrize(
    "case",
    ST01_NEGATIVE_CONTROLS["profile_freshness_boundaries"],
    ids=[case["id"] for case in ST01_NEGATIVE_CONTROLS["profile_freshness_boundaries"]],
)
def test_negative_control_capability_profile_freshness_boundaries(
    case: dict[str, Any],
) -> None:
    res = ipados.evaluate_capability_profile(
        case["model_name"], case["os_version"], case["evaluated_at"]
    )
    assert res["status"] == case["expected_status"]
    assert res["is_stale"] is case["expected_is_stale"]
    assert res["traits_verified"] is case["expected_traits_verified"]
    assert res["stale_reasons"] == case["expected_stale_reasons"]
    assert res["hardware_revision"] == "unknown"
    if not case["expected_traits_verified"]:
        assert res["traits"] == {}


def test_catalog_projection_isolation_and_boundary_error_guards() -> None:
    controls = ST01_NEGATIVE_CONTROLS["catalog_admission_controls"]
    forbidden = controls["forbidden_in_catalog_projection"]

    for doc in (ST01_FIXTURE_DOC, PARENT_FIXTURE_DOC):
        for case in doc["cases"]:
            scope = _build_scope(doc["base_scope"], case)
            rec = ipados.collect_ipados_record(
                case["payload"], scope, profile=case.get("profile_override")
            )
            proj = ipados.catalog_projection(rec)
            serialized = json.dumps(proj)
            assert proj["catalog_id"] is None, case["id"]
            assert proj["match_confidence"] is None, case["id"]
            for token in forbidden:
                assert token not in serialized, (case["id"], token)

    for field in controls["user_data_only_fields"]:
        assert ipados_policy.catalog_admission(f"record.{field}") == "user_data_only", field
    for field in controls["catalog_safe_fields"]:
        assert ipados_policy.catalog_admission(f"record.{field}") == "catalog_safe", field

    # Defensive guard: catalog_projection rejects any synthetic user_data leak if injected
    scope = ipados.IpadosScope(**ST01_FIXTURE_DOC["base_scope"], surface="DeviceInformation")
    valid_rec = ipados.collect_ipados_record(
        {"Status": "Acknowledged", "UDID": "EXAMPLE-IPAD-UDID-6001", "QueryResponses": {"ModelName": "iPad13,4"}},
        scope,
    )
    assert ipados.catalog_projection(valid_rec)["hardware_catalog"]["ModelName"] == "iPad13,4"

    with pytest.raises(ipados.IpadosContractError, match="scope must be an IpadosScope"):
        ipados.collect_ipados_record({}, "not-a-scope")  # type: ignore[arg-type]
    with pytest.raises(
        ipados.IpadosContractError, match="record must be an IpadosInventoryRecord"
    ):
        ipados.catalog_projection({})  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="field_path"):
        ipados_policy.catalog_admission("")

    with tempfile.TemporaryDirectory() as tmpdir:
        bad_json = Path(tmpdir) / "bad.json"
        bad_json.write_text("{not-json", encoding="utf-8")
        with pytest.raises(ipados.IpadosContractError, match="invalid JSON"):
            ipados.load_fixture(bad_json)
        with pytest.raises(ipados.IpadosContractError, match="cannot read fixture"):
            ipados.load_fixture(Path(tmpdir) / "missing.json")


# --- 6. Scoped verification report & explicit unexercised capabilities -----


def test_scoped_verification_report_and_unexercised_capabilities() -> None:
    report = build_contract_verification_report()
    assert report["work_item"] == "UAD-E11-WP06-T01-ST02"
    assert report["issue"] == 798
    assert report["parent_issue"] == 777
    assert report["sibling_fixture_issue"] == 797
    assert report["contract"] == "uad.e11.apple.ipados"
    assert report["schema_version"] == ipados.SCHEMA_VERSION
    assert report["collector_version"] == ipados.COLLECTOR_VERSION
    assert report["invariant"] == INVARIANT_STATEMENT
    assert report["offline_only"] is True
    assert report["live_device_used"] is False
    assert report["live_network_used"] is False
    assert report["zero_device_control_commands"] is True
    assert report["desktop_app_enumeration_supported"] is False
    assert report["hardware_revision_guessed"] is False
    assert report["unknown_denied_separated"] is True
    assert report["exercised"] == {
        "st01_cases": 28,
        "st01_expected_outputs": 28,
        "parent_cases": 20,
        "invalid_scopes": 10,
        "invalid_fixtures": 12,
        "refused_desktop_surfaces": 10,
        "refused_device_control_commands": 9,
        "profile_freshness_boundaries": 7,
    }

    deferred_section = _extract_section(
        CONTRACT_DOC, "9. Verification and deferred scope"
    ).lower()
    unexercised = report["unexercised_capabilities"]
    assert len(unexercised) >= 4
    for item in unexercised:
        assert item["id"]
        assert item["capability"]
        assert item["reason"]
        assert item["contract_section_9_keyword"] in deferred_section
